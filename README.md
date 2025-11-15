# Student Health Records Access Chain

A secure decentralized access control system for student medical and wellness records built on the Stacks blockchain using Clarity smart contracts.

## Overview

The Student Health Records Access Chain provides a transparent, immutable, and HIPAA-compliant approach to managing access to sensitive student health information. The system ensures that only authorized medical personnel can access student records while maintaining a complete audit trail of all access events.

## Features

### Decentralized Access Control
- Role-based permissions for medical personnel
- Secure authorization mechanisms
- Granular access levels (read, write, full access)
- Multi-signature approval for sensitive records

### Immutable Audit Trail
- Complete logging of every record access event
- Timestamps and accessor identification
- Compliance with regulatory requirements
- Tamper-proof record history

### Privacy & Security
- Encryption-ready architecture
- Permission revocation capabilities
- Emergency override protocols
- Student consent management

## Architecture

The system consists of two primary smart contracts:

### 1. Record Access Contract (`record-access.clar`)
Controls access permissions for approved medical personnel. This contract manages:
- Healthcare provider registration and verification
- Permission grants and revocations
- Access level assignment
- Student record ownership
- Emergency access protocols

### 2. Activity Log Contract (`activity-log.clar`)
Maintains an immutable log of every record access event for compliance. This contract handles:
- Access event logging
- Timestamp recording
- Accessor identification
- Action type tracking
- Query and reporting capabilities

## Smart Contract Functions

### Record Access Management
- `register-provider`: Register authorized healthcare providers
- `grant-access`: Grant access permissions to specific records
- `revoke-access`: Remove access permissions
- `check-permission`: Verify if a provider has access
- `update-access-level`: Modify permission levels

### Activity Logging
- `log-access-event`: Record an access event
- `get-access-history`: Retrieve access logs for a record
- `get-provider-activity`: View all actions by a specific provider
- `generate-compliance-report`: Create audit reports

## Getting Started

### Prerequisites
- [Clarinet](https://github.com/hirosystems/clarinet) installed
- Node.js and npm
- Git

### Installation

```bash
# Clone the repository
git clone https://github.com/victorjokz-ux/student-health-records-access-chain.git

# Navigate to project directory
cd student-health-records-access-chain

# Install dependencies
npm install
```

### Testing

```bash
# Check contract syntax
clarinet check

# Run unit tests
clarinet test

# Run integration tests
npm test
```

### Deployment

```bash
# Deploy to Devnet
clarinet integrate

# Deploy to Testnet
clarinet deploy --testnet

# Deploy to Mainnet
clarinet deploy --mainnet
```

## Usage Example

### Registering a Healthcare Provider
```clarity
(contract-call? .record-access register-provider 
  'SP2PROVIDER123 
  "Dr. Jane Smith" 
  "Physician")
```

### Granting Access to a Record
```clarity
(contract-call? .record-access grant-access 
  u12345 
  'SP2PROVIDER123 
  "read-write")
```

### Logging an Access Event
```clarity
(contract-call? .activity-log log-access-event 
  u12345 
  'SP2PROVIDER123 
  "view-record")
```

## Compliance

This system is designed with compliance in mind for:
- **HIPAA** (Health Insurance Portability and Accountability Act)
- **FERPA** (Family Educational Rights and Privacy Act)
- **GDPR** (General Data Protection Regulation - where applicable)

The immutable audit trail ensures all access events are permanently recorded for regulatory review and compliance verification.

## Security Considerations

- All sensitive data should be encrypted off-chain
- Smart contracts manage access control and audit logging only
- Private keys must be securely managed
- Regular security audits recommended
- Multi-signature requirements for sensitive operations

## Development Roadmap

- [x] Core access control functionality
- [x] Immutable activity logging
- [ ] Integration with health record storage systems
- [ ] Mobile application for providers
- [ ] Student self-service portal
- [ ] Advanced analytics and reporting
- [ ] Multi-institutional support

## Contributing

Contributions are welcome! Please read our contributing guidelines and submit pull requests to the `development` branch.

## License

MIT License - see LICENSE file for details

## Support

For questions or support, please open an issue on GitHub or contact the development team.

## Acknowledgments

Built with Clarity smart contracts on the Stacks blockchain, leveraging Bitcoin's security for healthcare data management.
