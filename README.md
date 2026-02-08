# JWT Authentication Demo - Security Vulnerability Showcase

A deliberately vulnerable JWT authentication demo designed to teach common JWT security misconfigurations and attack vectors.

## ⚠️ WARNING

**This application contains INTENTIONAL security vulnerabilities for educational purposes only.** Do not use this code in production. All vulnerabilities are enabled by default.

## Quick Start

```bash
npm install
npm start
```

Open http://localhost:3000 in your browser.

**Default Credentials:**
- Admin: `admin` / `admin123`
- Guest: `guest` / `guest123`

---

## 🎯 Vulnerabilities & Attack Tutorials

### VULNERABILITY #1: Weak Secret (Brute Force)

**Description:** The JWT secret is a simple dictionary word that can be cracked.

**Current Setting:** `SECRET: 'secret123'`

**Attack Path:**
1. Capture a JWT token from the application (login with any user)
2. Use `jwt_tool` or `hashcat` to brute force the secret:
   ```bash
   hashcat -m 16500 -a 0 <path to hash file> <path to wordlist>
   ```
3. Once the secret is found, forge arbitrary tokens with any payload

**Why It's Dangerous:**
- With a weak secret, an attacker can sign valid JWTs with fake user data
- Can impersonate admin users
- Can create tokens that never expire

**Tools to Try:**
- [`jwt_tool`](https://github.com/ticarpi/jwt_tool) - JWT security tool
- `hashcat` - GPU-accelerated password cracking
- [`john`](https://www.openwall.com/john/) - The Ripper password cracker

---

### VULNERABILITY #2: No Expiration

**Description:** Tokens never expire. Once issued, they're valid forever.

**Current Setting:** `EXPIRATION: null`

**Attack Path:**
1. Log in and capture a valid JWT
2. This token can be used indefinitely (even after the user changes their password)
3. If a token is stolen, it remains valid forever

**Why It's Dangerous:**
- Stolen tokens become permanent credentials
- Compromised JWTs can't be revoked easily
- Increases window for token theft exploitation

**To Test:**
- Log in and get a token
- Use it to access `/api/dashboard` multiple times
- Token is always valid, never expires

---

### VULNERABILITY #3: Sensitive Data in Payload

**Description:** The password hash is included in the JWT payload.

**Current Setting:** `INCLUDE_SENSITIVE_DATA: true`

**What Gets Leaked:**
```json
{
  "id": 1,
  "username": "admin",
  "name": "Admin User",
  "roles": ["admin", "user"],
  "passwordHash": "5f4dcc3b5aa765d61d8327deb882cf99" ← LEAKED!
}
```

**Attack Path:**
1. Decode any JWT token (no verification needed):
   ```bash
   echo "<JWT>" | cut -d. -f2 | base64 -d
   ```
2. Extract the password hash
3. Attempt hash cracking with `hashcat`:
   ```bash
   hashcat -m 0 -a 0 hash.txt rockyou.txt
   ```
4. Use cracked password to log in

**Why It's Dangerous:**
- JWTs are only BASE64 encoded, not encrypted
- Anyone with the token can read the payload
- Sensitive data should never be included

**To Verify:**
- Log in at http://localhost:3000
- Click "Decode Token" on dashboard
- Password hash is visible in the payload

---

### VULNERABILITY #4: Accepting Expired Tokens

**Description:** The server accepts tokens even after their expiration time.

**Current Setting:** `ignoreExpiration: true`

**Attack Path:**
1. Login to get a valid token
2. Wait for it to expire (or manually set it to expire in 1 second)
3. Token still works for accessing protected endpoints
4. Expired tokens can be used indefinitely

**Why It's Dangerous:**
- Defeats the purpose of token expiration
- Stolen old tokens remain valid
- Harder to force re-authentication

**To Verify:**
- In `server.js`, set `EXPIRATION: '1s'` (1 second)
- Login and get token
- Wait 2+ seconds
- Token still works on `/api/dashboard`

---

### VULNERABILITY #5: Accepting Multiple Algorithms

**Description:** Server accepts tokens signed with different algorithms.

**Current Setting:** `algorithms: ['HS256', 'HS512']`

**Attack Path:**
Algorithm confusion attacks occur when servers accept multiple signature algorithms:
1. If using RS256 (asymmetric), attacker might submit HS256 (symmetric) with public key as secret
2. Server might accept mismatched algorithms during implementation
3. Reduces security to the weakest accepted algorithm

**Why It's Dangerous:**
- Downgrade attacks to weaker algorithms
- In asymmetric scenarios, can forge tokens
- Unnecessary algorithm flexibility increases attack surface

**To Test:**
- Try creating tokens with HS256 and HS512
- Both will be accepted (currently accepts HS256 and HS512)

**Note:** Modern JWT libraries intentionally block the `'none'` algorithm as it requires additional server-side configuration to accept. This demo focuses on realistic vulnerabilities.

---

### VULNERABILITY #6: JWT Secret Used for Password Hashing

**Description:** The same secret used to sign JWTs is reused as the HMAC key for password hashing.

**Current Setting:** `USE_SECRET_FOR_PASSWORD_HASHING: true`

**Attack Path (Password Registration Forgery):**

This is a **sophisticated attack** combining multiple vulnerabilities:

1. **Craft admin JWT:**
   - Use jwt.io or Node.js to create a JWT with admin role:
   ```json
   Header: {"alg":"HS256","typ":"JWT"}
   Payload: {"id":999,"username":"attacker","name":"Attacker","roles":["admin"]}
   ```
   - This generates a token like: `eyJhbGc...eyJpZC...SIGNATURE`

2. **Extract header.payload (without signature):**
   - Take everything before the last dot
   - Example: `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpZCI6OTk5LCJ1c2VybmFtZSI6ImF0dGFja2VyIiwibmFtZSI6IkF0dGFja2VyIiwicm9sZXMiOlsiYWRtaW4iXX0`

3. **Register with this as password:**
   - Go to http://localhost:3000/register
   - Username: `attacker`
   - Password: (paste the header.payload string from step 2)
   - Name: `Attacker`

4. **Extract password hash from response:**
   - Server returns a JWT containing the password hash
   - Since `INCLUDE_SENSITIVE_DATA: true`, decode it and see the hash
   - This hash IS the signature of your crafted admin JWT!

5. **Construct full JWT:**
   - Take your header.payload from step 2
   - Add the signature from step 4
   - Full JWT: `header.payload.signature`

6. **Use forged JWT:**
   - Send this JWT to http://localhost:3000/api/dashboard
   - You have admin access!

**Why It's Dangerous:**
- Attacker can create tokens with any role
- Bypasses normal authentication completely
- Works because server trusts JWT signature without validating role was earned

**Node.js Proof of Concept:**
```javascript
const jwt = require('jsonwebtoken');
const crypto = require('crypto');

const SECRET = 'secret123';

// Step 1: Create admin payload
const adminPayload = {
  id: 999,
  username: 'attacker',
  name: 'Attacker',
  roles: ['admin']
};

// Step 2: Sign to get the signature
const token = jwt.sign(adminPayload, SECRET, { algorithm: 'HS256' });
const parts = token.split('.');
const headerPayload = `${parts[0]}.${parts[1]}`;
const signature = parts[2];

console.log('Header.Payload:', headerPayload);
console.log('Expected Signature:', signature);

// This is what the password hash would be:
const passwordHash = crypto.createHmac('sha256', SECRET)
  .update(headerPayload)
  .digest('hex');

console.log('Password hash:', passwordHash);
// If INCLUDE_SENSITIVE_DATA is true, this matches what server returns!
```

---

### VULNERABILITY #7: No Claim Validation

**Description:** Server verifies JWT signature but doesn't validate claims like issuer or audience.

**Current Issue:** Any JWT with a valid signature is accepted, regardless of who issued it or what it was intended for.

**Attack Path:**
- If multiple services share the same secret (BAD practice)
- JWTs from other services are accepted by this app
- No way to validate tokens came from expected issuer

**Why It's Dangerous:**
- Tokens intended for one service work on all services sharing the secret
- Lateral movement between services
- Token reuse across systems

**Proper Validation Should Include:**
```javascript
const options = {
  issuer: 'https://auth.example.com',
  audience: 'my-app',
  algorithms: ['HS256']
};
jwt.verify(token, secret, options);
```

---

### VULNERABILITY #8: Hardcoded Secret in Source Code

**Description:** JWT secret is hardcoded in `server.js` instead of using environment variables.

**Current Setting:** `SECRET: 'secret123'`

**Attack Path:**
1. Access to source code (GitHub, git history, etc.)
2. Secret is immediately compromised
3. Attacker can sign valid JWTs indefinitely

**Why It's Dangerous:**
- Secret appears in version control history (even after deletion)
- Visible to anyone with code access
- Can't be rotated without code change

**Proper Way:**
```javascript
SECRET: process.env.JWT_SECRET || 'default-secret',
```

Then set via environment:
```bash
export JWT_SECRET="strong-random-secret"
npm start
```

---

## 📚 Learning Resources

- [JWT Introduction](https://jwt.io/introduction)
- [JWT Best Practices](https://tools.ietf.org/html/rfc8949)
- [OWASP JWT Security](https://owasp.org/www-community/attacks/JWT_token_header_parameter_injection)
- [jwt_tool Documentation](https://github.com/ticarpi/jwt_tool)

## Setup

```bash
npm install
npm start
```

Open http://localhost:3000 in your browser.

## Default Users

- **Admin**: username: `admin`, password: `admin123`
- **Guest**: Register via the registration page

## Configuration

Edit `server.js` to modify JWT settings:
- `JWT_SECRET`: Change the secret key
- `JWT_ALGORITHM`: Change signing algorithm
- `JWT_EXPIRATION`: Set token expiration time
- Verification options
