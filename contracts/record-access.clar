;; Student Health Records Access Control Contract
;; Controls access permissions for approved medical personnel

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-authorized (err u101))
(define-constant err-provider-not-found (err u102))
(define-constant err-invalid-access-level (err u103))
(define-constant err-record-not-found (err u104))
(define-constant err-provider-exists (err u105))
(define-constant err-invalid-student-id (err u106))
(define-constant err-access-denied (err u107))
(define-constant err-emergency-override-active (err u108))

;; Access level constants
(define-constant access-none u0)
(define-constant access-read u1)
(define-constant access-read-write u2)
(define-constant access-full u3)
(define-constant access-emergency u4)

;; Data Variables
(define-data-var emergency-mode-active bool false)
(define-data-var total-providers uint u0)
(define-data-var total-records uint u0)

;; Data Maps

;; Healthcare provider registry
(define-map providers
    principal
    {
        name: (string-ascii 100),
        role: (string-ascii 50),
        is-active: bool,
        registration-date: uint,
        verified: bool
    }
)

;; Student health records metadata
(define-map health-records
    uint ;; record-id
    {
        student-id: uint,
        owner: principal,
        created-at: uint,
        last-updated: uint,
        is-active: bool,
        requires-consent: bool
    }
)

;; Access permissions mapping
(define-map access-permissions
    {record-id: uint, provider: principal}
    {
        access-level: uint,
        granted-by: principal,
        granted-at: uint,
        expires-at: (optional uint),
        revoked: bool
    }
)

;; Student consent tracking
(define-map student-consent
    {student-id: uint, provider: principal}
    {
        consent-given: bool,
        consent-date: uint,
        consent-type: (string-ascii 50)
    }
)

;; Emergency access overrides
(define-map emergency-overrides
    principal
    {
        override-active: bool,
        activated-by: principal,
        activated-at: uint,
        reason: (string-ascii 200)
    }
)

;; Provider specializations count
(define-map provider-stats
    principal
    {
        total-accesses: uint,
        records-accessible: uint,
        last-access: uint
    }
)

;; Read-only Functions

;; Check if caller is contract owner
(define-read-only (is-contract-owner)
    (is-eq tx-sender contract-owner)
)

;; Get provider information
(define-read-only (get-provider (provider principal))
    (map-get? providers provider)
)

;; Get health record metadata
(define-read-only (get-health-record (record-id uint))
    (map-get? health-records record-id)
)

;; Check access permission for a provider to a specific record
(define-read-only (check-access-permission (record-id uint) (provider principal))
    (let
        (
            (permission (map-get? access-permissions {record-id: record-id, provider: provider}))
            (record (map-get? health-records record-id))
            (provider-info (map-get? providers provider))
        )
        (if (and (is-some permission) (is-some record) (is-some provider-info))
            (let
                (
                    (perm (unwrap-panic permission))
                    (rec (unwrap-panic record))
                    (prov (unwrap-panic provider-info))
                )
                (ok {
                    has-access: (and 
                        (not (get revoked perm))
                        (get is-active prov)
                        (get is-active rec)
                        (> (get access-level perm) access-none)
                    ),
                    access-level: (get access-level perm)
                })
            )
            (ok {has-access: false, access-level: access-none})
        )
    )
)

;; Verify if provider has minimum access level
(define-read-only (has-minimum-access (record-id uint) (provider principal) (required-level uint))
    (let
        (
            (permission (map-get? access-permissions {record-id: record-id, provider: provider}))
        )
        (match permission
            perm (ok (>= (get access-level perm) required-level))
            (ok false)
        )
    )
)

;; Check if emergency mode is active
(define-read-only (is-emergency-mode-active)
    (ok (var-get emergency-mode-active))
)

;; Get provider statistics
(define-read-only (get-provider-stats (provider principal))
    (map-get? provider-stats provider)
)

;; Public Functions

;; Register a new healthcare provider
(define-public (register-provider (provider principal) (name (string-ascii 100)) (role (string-ascii 50)))
    (begin
        (asserts! (is-contract-owner) err-owner-only)
        (asserts! (is-none (map-get? providers provider)) err-provider-exists)
        (map-set providers provider {
            name: name,
            role: role,
            is-active: true,
            registration-date: stacks-block-height,
            verified: true
        })
        (map-set provider-stats provider {
            total-accesses: u0,
            records-accessible: u0,
            last-access: u0
        })
        (var-set total-providers (+ (var-get total-providers) u1))
        (ok true)
    )
)

;; Create a new health record
(define-public (create-health-record (student-id uint) (requires-consent bool))
    (let
        (
            (record-id (+ (var-get total-records) u1))
        )
        (asserts! (> student-id u0) err-invalid-student-id)
        (map-set health-records record-id {
            student-id: student-id,
            owner: tx-sender,
            created-at: stacks-block-height,
            last-updated: stacks-block-height,
            is-active: true,
            requires-consent: requires-consent
        })
        (var-set total-records record-id)
        (ok record-id)
    )
)

;; Grant access to a provider for a specific record
(define-public (grant-access (record-id uint) (provider principal) (access-level uint) (expires-at (optional uint)))
    (let
        (
            (record (unwrap! (map-get? health-records record-id) err-record-not-found))
            (provider-info (unwrap! (map-get? providers provider) err-provider-not-found))
        )
        (asserts! (is-eq tx-sender (get owner record)) err-not-authorized)
        (asserts! (get is-active provider-info) err-not-authorized)
        (asserts! (<= access-level access-full) err-invalid-access-level)
        (map-set access-permissions {record-id: record-id, provider: provider} {
            access-level: access-level,
            granted-by: tx-sender,
            granted-at: stacks-block-height,
            expires-at: expires-at,
            revoked: false
        })
        ;; Update provider stats
        (match (map-get? provider-stats provider)
            stats (map-set provider-stats provider {
                total-accesses: (get total-accesses stats),
                records-accessible: (+ (get records-accessible stats) u1),
                last-access: (get last-access stats)
            })
            true
        )
        (ok true)
    )
)

;; Revoke access from a provider
(define-public (revoke-access (record-id uint) (provider principal))
    (let
        (
            (record (unwrap! (map-get? health-records record-id) err-record-not-found))
            (permission (unwrap! (map-get? access-permissions {record-id: record-id, provider: provider}) err-not-authorized))
        )
        (asserts! (is-eq tx-sender (get owner record)) err-not-authorized)
        (map-set access-permissions {record-id: record-id, provider: provider}
            (merge permission {revoked: true})
        )
        ;; Update provider stats
        (match (map-get? provider-stats provider)
            stats (map-set provider-stats provider {
                total-accesses: (get total-accesses stats),
                records-accessible: (if (> (get records-accessible stats) u0) 
                    (- (get records-accessible stats) u1) 
                    u0),
                last-access: (get last-access stats)
            })
            true
        )
        (ok true)
    )
)

;; Update provider status
(define-public (update-provider-status (provider principal) (is-active bool))
    (let
        (
            (provider-info (unwrap! (map-get? providers provider) err-provider-not-found))
        )
        (asserts! (is-contract-owner) err-owner-only)
        (map-set providers provider (merge provider-info {is-active: is-active}))
        (ok true)
    )
)

;; Toggle emergency mode
(define-public (toggle-emergency-mode)
    (begin
        (asserts! (is-contract-owner) err-owner-only)
        (var-set emergency-mode-active (not (var-get emergency-mode-active)))
        (ok (var-get emergency-mode-active))
    )
)

;; Grant student consent to provider
(define-public (grant-student-consent (student-id uint) (provider principal) (consent-type (string-ascii 50)))
    (begin
        (map-set student-consent {student-id: student-id, provider: provider} {
            consent-given: true,
            consent-date: stacks-block-height,
            consent-type: consent-type
        })
        (ok true)
    )
)

;; Revoke student consent
(define-public (revoke-student-consent (student-id uint) (provider principal))
    (let
        (
            (consent (unwrap! (map-get? student-consent {student-id: student-id, provider: provider}) err-not-authorized))
        )
        (map-set student-consent {student-id: student-id, provider: provider}
            (merge consent {consent-given: false})
        )
        (ok true)
    )
)

;; Record access attempt (updates stats)
(define-public (record-access-attempt (provider principal))
    (let
        (
            (stats (default-to {total-accesses: u0, records-accessible: u0, last-access: u0}
                (map-get? provider-stats provider)))
        )
        (map-set provider-stats provider {
            total-accesses: (+ (get total-accesses stats) u1),
            records-accessible: (get records-accessible stats),
            last-access: stacks-block-height
        })
        (ok true)
    )
)

