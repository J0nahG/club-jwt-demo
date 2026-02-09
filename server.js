const express = require('express');
const jwt = require('jsonwebtoken');
const bodyParser = require('body-parser');
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = 3000;

// ============================================
// CUSTOMIZABLE JWT CONFIGURATION
// Modify these settings to demonstrate REAL security misconfigurations
// ============================================

const JWT_CONFIG = {
    // VULNERABILITY #1: Weak secret - easy to brute force
    // Brute forceable with tools like hashcat, jwt_tool, or john
    SECRET: 'secret123',
    
    // Algorithm to use for signing
    ALGORITHM: 'HS256',
    
    // VULNERABILITY #2: Predictable/hardcoded secret
    // Should use environment variables, never hardcode in source
    // SECRET: process.env.JWT_SECRET || 'fallback-secret', // BAD: weak fallback
    
    // VULNERABILITY #3: No expiration - tokens never expire!
    // Set to null to create tokens valid forever
    EXPIRATION: null, // VULNERABLE: null = tokens never expire
    
    // VULNERABILITY #4: Not validating algorithms strictly
    // Multiple algorithms can enable algorithm confusion attacks
    VERIFY_OPTIONS: {
        algorithms: ['HS256', 'HS512', 'none'], // VULNERABLE: accepts multiple algorithms
        ignoreExpiration: true, // VULNERABLE: accepts expired tokens
    },
    
    // VULNERABILITY #5: Including sensitive data in payload
    // JWTs are only base64 encoded, NOT encrypted!
    INCLUDE_SENSITIVE_DATA: true, // VULNERABLE: password hash leaked
    
    // VULNERABILITY #6: Using JWT secret for password hashing
    // Allows attackers to forge JWTs via password registration
    USE_SECRET_FOR_PASSWORD_HASHING: true, // VULNERABLE: CRITICAL!
};

function base64UrlEncode(value) {
    return Buffer.from(JSON.stringify(value))
        .toString('base64')
        .replace(/=/g, '')
        .replace(/\+/g, '-')
        .replace(/\//g, '_');
}

function resolveExpiration(expiresIn) {
    if (!expiresIn) {
        return null;
    }

    const nowSeconds = Math.floor(Date.now() / 1000);

    if (typeof expiresIn === 'number') {
        return nowSeconds + expiresIn;
    }

    if (typeof expiresIn === 'string') {
        const trimmed = expiresIn.trim();
        const plainSeconds = Number(trimmed);
        if (!Number.isNaN(plainSeconds)) {
            return nowSeconds + plainSeconds;
        }

        const match = trimmed.match(/^(\d+)([smhd])$/);
        if (match) {
            const amount = Number(match[1]);
            const unit = match[2];
            const multipliers = { s: 1, m: 60, h: 3600, d: 86400 };
            return nowSeconds + amount * multipliers[unit];
        }
    }

    throw new Error('Unsupported expiresIn format for none algorithm');
}

function signToken(payload, algorithm, expiresIn) {
    if (algorithm === 'none') {
        const header = { alg: 'none', typ: 'JWT' };
        const extendedPayload = { ...payload };
        const exp = resolveExpiration(expiresIn);
        if (exp) {
            extendedPayload.exp = exp;
        }

        return `${base64UrlEncode(header)}.${base64UrlEncode(extendedPayload)}.`;
    }

    const tokenOptions = {
        algorithm
    };

    if (expiresIn) {
        tokenOptions.expiresIn = expiresIn;
    }

    return jwt.sign(payload, JWT_CONFIG.SECRET, tokenOptions);
}

function verifyToken(token) {
    const decoded = jwt.decode(token, { complete: true });

    if (!decoded || !decoded.header) {
        throw new Error('Invalid token format');
    }

    if (decoded.header.alg === 'none' && JWT_CONFIG.VERIFY_OPTIONS.algorithms.includes('none')) {
        return decoded.payload;
    }

    return jwt.verify(token, JWT_CONFIG.SECRET, JWT_CONFIG.VERIFY_OPTIONS);
}

// MISCONFIGURATION #6: Secret exposed in client-side code or version control
// Never commit secrets to git or send them to the client!

// Function to hash passwords (INSECURE if using JWT secret!)
function hashPassword(password) {
    if (JWT_CONFIG.USE_SECRET_FOR_PASSWORD_HASHING) {
        // CRITICAL VULNERABILITY: Using JWT secret as HMAC key for passwords
        // An attacker can set their password to a crafted JWT, then the hash
        // returned will be the JWT signature, revealing if they guessed correctly!
        return crypto.createHmac('sha256', JWT_CONFIG.SECRET)
            .update(password)
            .digest('hex');
    } else {
        // Proper way: use a password-specific salt (still simplified for demo)
        return crypto.createHash('sha256').update(password).digest('hex');
    }
}

// In-memory user database
const users = [
    { id: 1, username: 'admin', password: hashPassword('admin123'), name: 'Admin User', roles: ['admin', 'user'] },
    { id: 2, username: 'guest', password: hashPassword('guest123'), name: 'Guest User', roles: ['user'] }
];

// Middleware
app.use(bodyParser.json());
app.use(express.static('public'));

// ============================================
// AUTHENTICATION ENDPOINTS
// ============================================

// Login endpoint
app.post('/api/login', (req, res) => {
    const { username, password } = req.body;
    
    const hashedPassword = hashPassword(password);
    const user = users.find(u => u.username === username && u.password === hashedPassword);
    
    if (!user) {
        return res.status(401).json({ error: 'Invalid credentials' });
    }
    
    // Generate JWT with customizable settings
    const payload = {
        id: user.id,
        username: user.username,
        name: user.name,
        roles: user.roles,
        // MISCONFIGURATION: Including sensitive data (if enabled)
        ...(JWT_CONFIG.INCLUDE_SENSITIVE_DATA && { passwordHash: user.password })
    };
    
    const token = signToken(payload, JWT_CONFIG.ALGORITHM, JWT_CONFIG.EXPIRATION);
    
    res.json({
        token,
        user: {
            id: user.id,
            username: user.username,
            name: user.name,
            roles: user.roles
        }
    });
});

// Register endpoint (guest users only)
app.post('/api/register', (req, res) => {
    const { username, password, name } = req.body;
    
    if (!username || !password || !name) {
        return res.status(400).json({ error: 'All fields are required' });
    }
    
    // Check if user already exists
    if (users.find(u => u.username === username)) {
        return res.status(400).json({ error: 'Username already exists' });
    }
    
    // Hash the password (VULNERABLE if using JWT secret!)
    const hashedPassword = hashPassword(password);
    
    // Create new guest user
    const newUser = {
        id: users.length + 1,
        username,
        password: hashedPassword,
        name,
        roles: ['user'] // Guests get 'user' role only
    };
    
    users.push(newUser);
    
    // Generate JWT
    const payload = {
        id: newUser.id,
        username: newUser.username,
        name: newUser.name,
        roles: newUser.roles,
        // MISCONFIGURATION: Including sensitive data (if enabled)
        ...(JWT_CONFIG.INCLUDE_SENSITIVE_DATA && { passwordHash: newUser.password })
    };
    
    const token = signToken(payload, JWT_CONFIG.ALGORITHM, JWT_CONFIG.EXPIRATION);
    
    res.json({
        token,
        user: {
            id: newUser.id,
            username: newUser.username,
            name: newUser.name,
            roles: newUser.roles
        }
    });
});

// Middleware to verify JWT
function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    
    if (!token) {
        return res.status(401).json({ error: 'No token provided' });
    }
    
    try {
        // Verify token with configured options
        const verified = verifyToken(token);
        req.user = verified;
        
        // MISCONFIGURATION #7: Not validating token claims
        // In production, you should validate: issuer, audience, not-before, etc.
        
        next();
    } catch (err) {
        return res.status(403).json({ error: 'Invalid or expired token', details: err.message });
    }
}

// Dashboard endpoint (protected)
app.get('/api/dashboard', authenticateToken, (req, res) => {
    const isAdmin = req.user.roles && req.user.roles.includes('admin');
    
    res.json({
        user: {
            name: req.user.name,
            username: req.user.username,
            roles: req.user.roles
        },
        isAdmin,
        message: isAdmin 
            ? 'Welcome to the Admin Dashboard! You have full access to all features.'
            : 'Welcome to your Dashboard! You have standard user access.',
        data: isAdmin 
            ? {
                totalUsers: users.length,
                users: users.map(u => ({ id: u.id, username: u.username, name: u.name, roles: u.roles })),
                systemInfo: 'Admin privileges active'
            }
            : {
                info: 'Your account is active',
                features: ['View profile', 'Update settings', 'Access basic features']
            }
    });
});

// Decode JWT endpoint (for demonstration purposes - INSECURE!)
app.post('/api/decode', (req, res) => {
    const { token } = req.body;
    
    if (!token) {
        return res.status(400).json({ error: 'No token provided' });
    }
    
    try {
        // Decode without verification (DANGEROUS - for demo only!)
        const decoded = jwt.decode(token, { complete: true });
        res.json({
            header: decoded.header,
            payload: decoded.payload,
            signature: token.split('.')[2], // Show the signature for educational purposes
            warning: 'This decodes the token without verification - for demo purposes only!'
        });
    } catch (err) {
        return res.status(400).json({ error: 'Invalid token format', details: err.message });
    }
});

// TEMPORARY: Sign arbitrary JWT endpoint (for testing purposes)
app.post('/api/test/sign', (req, res) => {
    const { payload, algorithm, expiresIn } = req.body;
    
    if (!payload) {
        return res.status(400).json({ error: 'Payload is required' });
    }
    
    try {
        const selectedAlgorithm = algorithm || JWT_CONFIG.ALGORITHM;
        const token = signToken(payload, selectedAlgorithm, expiresIn);
        
        res.json({
            token,
            payload,
            algorithm: selectedAlgorithm,
            expiresIn: expiresIn || 'none',
            warning: 'TEMPORARY TESTING ENDPOINT - Remove in production!'
        });
    } catch (err) {
        return res.status(400).json({ error: 'Failed to sign token', details: err.message });
    }
});

// Serve HTML pages
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

app.get('/register', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'register.html'));
});

app.get('/dashboard', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'dashboard.html'));
});

// Start server
app.listen(PORT, () => {
    console.log(`
╔════════════════════════════════════════════════════════════╗
║       JWT Authentication Demo - ALL VULNERABILITIES ON      ║
╚════════════════════════════════════════════════════════════╝

🔴 STATUS: DELIBERATELY VULNERABLE - FOR EDUCATIONAL PURPOSES ONLY

Server running on: http://localhost:${PORT}

Default credentials:
  Admin:  username: admin  | password: admin123
  Guest:  username: guest  | password: guest123

⚠️  ACTIVE VULNERABILITIES:
  ✗ Weak secret: '${JWT_CONFIG.SECRET}'
  ✗ No expiration: Tokens valid forever
  ✗ Sensitive data: Password hashes in tokens
  ✗ Expired tokens accepted: Yes
  ✗ Multiple algorithms: Includes 'none'
  ✗ JWT secret = password hash key: Yes
  ✗ No claim validation

See README.md for attack tutorials on all vulnerabilities!
    `);
});