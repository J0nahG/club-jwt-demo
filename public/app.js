// JWT Token Management
function setToken(token) {
    localStorage.setItem('jwtToken', token);
}

function getToken() {
    return localStorage.getItem('jwtToken');
}

function removeToken() {
    localStorage.removeItem('jwtToken');
}

// API Helper Function
async function apiCall(url, options = {}) {
    const token = getToken();
    
    const headers = {
        'Content-Type': 'application/json',
        ...options.headers
    };
    
    if (token && options.authenticated !== false) {
        headers['Authorization'] = `Bearer ${token}`;
    }
    
    try {
        const response = await fetch(url, {
            ...options,
            headers
        });
        
        const data = await response.json();
        
        if (!response.ok) {
            throw new Error(data.error || 'Request failed');
        }
        
        return data;
    } catch (error) {
        throw error;
    }
}

// Show Message Helper
function showMessage(message, type = 'error') {
    const messageEl = document.getElementById('message');
    if (!messageEl) return;
    
    messageEl.textContent = message;
    messageEl.className = `message ${type}`;
    
    // Auto-hide success messages after 3 seconds
    if (type === 'success') {
        setTimeout(() => {
            messageEl.style.display = 'none';
        }, 3000);
    }
}

// Login Function
async function login(username, password) {
    try {
        const data = await apiCall('/api/login', {
            method: 'POST',
            body: JSON.stringify({ username, password }),
            authenticated: false
        });
        
        setToken(data.token);
        showMessage('Login successful! Redirecting...', 'success');
        
        setTimeout(() => {
            window.location.href = '/dashboard';
        }, 1000);
    } catch (error) {
        showMessage(error.message);
    }
}

// Register Function
async function register(name, username, password) {
    try {
        const data = await apiCall('/api/register', {
            method: 'POST',
            body: JSON.stringify({ name, username, password }),
            authenticated: false
        });
        
        setToken(data.token);
        showMessage('Registration successful! Redirecting...', 'success');
        
        setTimeout(() => {
            window.location.href = '/dashboard';
        }, 1000);
    } catch (error) {
        showMessage(error.message);
    }
}

// Logout Function
function logout() {
    removeToken();
    window.location.href = '/';
}

// Load Dashboard
async function loadDashboard() {
    try {
        const data = await apiCall('/api/dashboard');
        
        const contentEl = document.getElementById('dashboardContent');
        
        let html = `
            <div class="user-info">
                <h3>Welcome, ${data.user.name}!</h3>
                <p><strong>Username:</strong> ${data.user.username}</p>
                <p><strong>Roles:</strong> ${data.user.roles.map(role => 
                    `<span class="badge badge-${role}">${role.toUpperCase()}</span>`
                ).join(' ')}</p>
            </div>
            
            <div class="info-box">
                <h3>${data.isAdmin ? '👑 Admin Access' : '👤 User Access'}</h3>
                <p>${data.message}</p>
            </div>
        `;
        
        if (data.isAdmin) {
            html += `
                <div class="admin-section">
                    <h3>🔧 Admin Panel</h3>
                    <p><strong>Total Users:</strong> ${data.data.totalUsers}</p>
                    <p><strong>System Info:</strong> ${data.data.systemInfo}</p>
                    
                    <h4 style="margin-top: 20px;">User List:</h4>
                    <ul class="user-list">
                        ${data.data.users.map(user => `
                            <li>
                                <strong>${user.name}</strong> (@${user.username})
                                ${user.roles.map(role => 
                                    `<span class="badge badge-${role}">${role}</span>`
                                ).join(' ')}
                            </li>
                        `).join('')}
                    </ul>
                </div>
            `;
        } else {
            html += `
                <div style="margin-top: 20px;">
                    <h3>Available Features:</h3>
                    <ul class="feature-list">
                        ${data.data.features.map(feature => `<li>${feature}</li>`).join('')}
                    </ul>
                </div>
            `;
        }
        
        contentEl.innerHTML = html;
    } catch (error) {
        if (error.message.includes('token')) {
            showMessage('Session expired. Please login again.', 'error');
            setTimeout(() => {
                logout();
            }, 2000);
        } else {
            showMessage(error.message);
        }
    }
}

// Decode Token Function
async function decodeToken() {
    const token = getToken();
    
    if (!token) {
        showMessage('No token found', 'error');
        return;
    }
    
    try {
        const data = await apiCall('/api/decode', {
            method: 'POST',
            body: JSON.stringify({ token }),
            authenticated: false
        });
        
        const decodedEl = document.getElementById('decodedToken');
        decodedEl.innerHTML = `
            <h4>Decoded JWT:</h4>
            <p><strong>Header:</strong></p>
            <pre>${JSON.stringify(data.header, null, 2)}</pre>
            <p><strong>Payload:</strong></p>
            <pre>${JSON.stringify(data.payload, null, 2)}</pre>
            <div class="warning">⚠️ ${data.warning}</div>
        `;
        decodedEl.classList.add('show');
    } catch (error) {
        showMessage('Failed to decode token: ' + error.message, 'error');
    }
}
