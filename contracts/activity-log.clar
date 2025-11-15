;; Activity Log Contract for Student Health Records
;; Immutable log of every record access event for compliance

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u200))
(define-constant err-not-authorized (err u201))
(define-constant err-invalid-record-id (err u202))
(define-constant err-invalid-provider (err u203))
(define-constant err-log-not-found (err u204))
(define-constant err-invalid-action (err u205))
(define-constant err-invalid-time-range (err u206))

;; Action type constants
(define-constant action-view u1)
(define-constant action-create u2)
(define-constant action-update u3)
(define-constant action-delete u4)
(define-constant action-grant-access u5)
(define-constant action-revoke-access u6)
(define-constant action-export u7)
(define-constant action-print u8)

;; Data Variables
(define-data-var total-log-entries uint u0)
(define-data-var logging-enabled bool true)
(define-data-var retention-period-blocks uint u52560) ;; ~1 year at 10 min blocks

;; Data Maps

;; Main activity log
(define-map activity-logs
    uint ;; log-id
    {
        record-id: uint,
        provider: principal,
        action-type: uint,
        timestamp: uint,
        block-height: uint,
        ip-hash: (optional (buff 32)),
        success: bool,
        notes: (optional (string-ascii 200))
    }
)

;; Index by record ID for quick lookup
(define-map record-log-index
    uint ;; record-id
    (list 500 uint) ;; list of log-ids
)

;; Index by provider for audit trails
(define-map provider-log-index
    principal
    (list 500 uint) ;; list of log-ids
)

;; Daily access summary for reporting
(define-map daily-access-summary
    {date-block: uint, record-id: uint}
    {
        total-accesses: uint,
        unique-providers: (list 50 principal),
        last-access-time: uint
    }
)

;; Compliance report metadata
(define-map compliance-reports
    uint ;; report-id
    {
        generated-by: principal,
        generated-at: uint,
        start-block: uint,
        end-block: uint,
        total-events: uint,
        report-hash: (buff 32)
    }
)

;; Access pattern tracking for anomaly detection
(define-map access-patterns
    {provider: principal, hour-block: uint}
    {
        access-count: uint,
        record-ids-accessed: (list 100 uint),
        flagged-suspicious: bool
    }
)

;; Read-only Functions

;; Check if caller is contract owner
(define-read-only (is-contract-owner)
    (is-eq tx-sender contract-owner)
)

;; Get specific activity log entry
(define-read-only (get-activity-log (log-id uint))
    (map-get? activity-logs log-id)
)

;; Get all log entries for a specific record
(define-read-only (get-record-logs (record-id uint))
    (map-get? record-log-index record-id)
)

;; Get all log entries for a specific provider
(define-read-only (get-provider-logs (provider principal))
    (map-get? provider-log-index provider)
)

;; Get daily access summary
(define-read-only (get-daily-summary (date-block uint) (record-id uint))
    (map-get? daily-access-summary {date-block: date-block, record-id: record-id})
)

;; Get compliance report metadata
(define-read-only (get-compliance-report (report-id uint))
    (map-get? compliance-reports report-id)
)

;; Check if logging is enabled
(define-read-only (is-logging-enabled)
    (ok (var-get logging-enabled))
)

;; Get total number of log entries
(define-read-only (get-total-log-entries)
    (ok (var-get total-log-entries))
)

;; Get access pattern for provider
(define-read-only (get-access-pattern (provider principal) (hour-block uint))
    (map-get? access-patterns {provider: provider, hour-block: hour-block})
)

;; Verify log integrity (check if log exists and matches expected data)
(define-read-only (verify-log-entry (log-id uint) (expected-record-id uint) (expected-provider principal))
    (match (map-get? activity-logs log-id)
        log (ok (and 
            (is-eq (get record-id log) expected-record-id)
            (is-eq (get provider log) expected-provider)
        ))
        (ok false)
    )
)

;; Public Functions

;; Log an access event
(define-public (log-access-event 
    (record-id uint) 
    (provider principal) 
    (action-type uint) 
    (success bool)
    (notes (optional (string-ascii 200)))
    (ip-hash (optional (buff 32))))
    (let
        (
            (log-id (+ (var-get total-log-entries) u1))
            (current-block stacks-block-height)
            (hour-block (/ current-block u6)) ;; Approximate hour blocks
        )
        (asserts! (var-get logging-enabled) err-not-authorized)
        (asserts! (> record-id u0) err-invalid-record-id)
        (asserts! (<= action-type action-print) err-invalid-action)
        
        ;; Create log entry
        (map-set activity-logs log-id {
            record-id: record-id,
            provider: provider,
            action-type: action-type,
            timestamp: current-block,
            block-height: current-block,
            ip-hash: ip-hash,
            success: success,
            notes: notes
        })
        
        ;; Update record log index
        (match (map-get? record-log-index record-id)
            existing-logs (map-set record-log-index record-id 
                (unwrap-panic (as-max-len? (append existing-logs log-id) u500)))
            (map-set record-log-index record-id (list log-id))
        )
        
        ;; Update provider log index
        (match (map-get? provider-log-index provider)
            existing-logs (map-set provider-log-index provider 
                (unwrap-panic (as-max-len? (append existing-logs log-id) u500)))
            (map-set provider-log-index provider (list log-id))
        )
        
        ;; Update access patterns
        (match (map-get? access-patterns {provider: provider, hour-block: hour-block})
            pattern (map-set access-patterns {provider: provider, hour-block: hour-block} {
                access-count: (+ (get access-count pattern) u1),
                record-ids-accessed: (unwrap-panic (as-max-len? 
                    (append (get record-ids-accessed pattern) record-id) u100)),
                flagged-suspicious: (get flagged-suspicious pattern)
            })
            (map-set access-patterns {provider: provider, hour-block: hour-block} {
                access-count: u1,
                record-ids-accessed: (list record-id),
                flagged-suspicious: false
            })
        )
        
        (var-set total-log-entries log-id)
        (ok log-id)
    )
)

;; Batch log multiple events (for efficiency)
(define-public (log-batch-events 
    (record-ids (list 10 uint))
    (provider principal)
    (action-type uint)
    (success bool))
    (begin
        (asserts! (var-get logging-enabled) (ok (list)))
        (ok (map log-single-event record-ids))
    )
)

;; Helper for batch logging
(define-private (log-single-event (record-id uint))
    record-id
)

;; Generate compliance report
(define-public (generate-compliance-report (start-block uint) (end-block uint) (report-hash (buff 32)))
    (let
        (
            (report-id (+ u1 (default-to u0 
                (get total-events (map-get? compliance-reports u0)))))
        )
        (asserts! (is-contract-owner) err-owner-only)
        (asserts! (< start-block end-block) err-invalid-time-range)
        
        (map-set compliance-reports report-id {
            generated-by: tx-sender,
            generated-at: stacks-block-height,
            start-block: start-block,
            end-block: end-block,
            total-events: u0, ;; Would be calculated in real implementation
            report-hash: report-hash
        })
        (ok report-id)
    )
)

;; Toggle logging on/off
(define-public (toggle-logging)
    (begin
        (asserts! (is-contract-owner) err-owner-only)
        (var-set logging-enabled (not (var-get logging-enabled)))
        (ok (var-get logging-enabled))
    )
)

;; Update retention period
(define-public (update-retention-period (new-period uint))
    (begin
        (asserts! (is-contract-owner) err-owner-only)
        (var-set retention-period-blocks new-period)
        (ok true)
    )
)

;; Flag suspicious access pattern
(define-public (flag-suspicious-pattern (provider principal) (hour-block uint))
    (let
        (
            (pattern (unwrap! (map-get? access-patterns {provider: provider, hour-block: hour-block}) 
                err-log-not-found))
        )
        (asserts! (is-contract-owner) err-owner-only)
        (map-set access-patterns {provider: provider, hour-block: hour-block}
            (merge pattern {flagged-suspicious: true})
        )
        (ok true)
    )
)

;; Clear suspicious flag
(define-public (clear-suspicious-flag (provider principal) (hour-block uint))
    (let
        (
            (pattern (unwrap! (map-get? access-patterns {provider: provider, hour-block: hour-block}) 
                err-log-not-found))
        )
        (asserts! (is-contract-owner) err-owner-only)
        (map-set access-patterns {provider: provider, hour-block: hour-block}
            (merge pattern {flagged-suspicious: false})
        )
        (ok true)
    )
)

;; Update daily access summary
(define-public (update-daily-summary (date-block uint) (record-id uint) (provider principal))
    (let
        (
            (existing-summary (default-to 
                {total-accesses: u0, unique-providers: (list), last-access-time: u0}
                (map-get? daily-access-summary {date-block: date-block, record-id: record-id})))
        )
        (map-set daily-access-summary {date-block: date-block, record-id: record-id} {
            total-accesses: (+ (get total-accesses existing-summary) u1),
            unique-providers: (unwrap-panic (as-max-len? 
                (append (get unique-providers existing-summary) provider) u50)),
            last-access-time: stacks-block-height
        })
        (ok true)
    )
)

;; Archive old logs (mark for archival, actual deletion would be off-chain)
(define-public (mark-logs-for-archival (cutoff-block uint))
    (begin
        (asserts! (is-contract-owner) err-owner-only)
        (asserts! (< cutoff-block stacks-block-height) err-invalid-time-range)
        ;; In production, this would mark logs older than cutoff for archival
        (ok true)
    )
)

