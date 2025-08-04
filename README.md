# On-chain Multi-Factor Authentication
A decentralized two-factor authentication system built on Stacks blockchain using Clarity smart contracts.

## 🌟 Features

- ✅ Fully on-chain 2FA implementation
- 🔒 No central servers required
- 💪 Multiple authentication methods
- 🔄 Backup codes support
- 📱 Device signature management
- ⏰ Time-based code expiry
- 🛡️ Brute force protection

## 🚀 Getting Started

### Prerequisites

- Clarinet
- Node.js
- Stacks Wallet for Web

### Installation

1. Clone the repository:
```bash
git clone https://github.com/yourusername/on-chain-mfa
```

2. Install dependencies:
```bash
npm install
```

3. Run tests:
```bash
clarinet test
```

## 🔧 Usage

1. Register your account:
```typescript
contract.registerUser(Optional(recoveryAddress))
```

2. Initiate authentication:
```typescript
contract.initiateAuth()
```

3. Verify code:
```typescript
contract.verifyAuthCode(code)
```

## 🧪 Testing

Run the test suite:
```bash
clarinet test
```

## 🔒 Security Features

- Rate limiting on authentication attempts
- Time-based code expiration
- Secure backup code system
- Multiple device signature support
- Recovery address functionality

## 📱 UI Components

The following UI components are recommended:

1. Registration Dashboard
   - User registration form
   - Recovery address setup
   - Backup code generation

2. Authentication Portal
   - Code entry interface
   - Device management
   - Session status display

3. Security Settings
   - Backup code management
   - Device signature management
   - Recovery address updates

## 🤝 Contributing

Pull requests are welcome! Please read our contributing guidelines first.

## 📄 License

MIT
```
