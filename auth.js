// Element References (Conditional based on which page is loaded)
const authForm = document.getElementById('auth-form');
const authLoading = document.getElementById('auth-loading');
const authTitle = document.getElementById('auth-title');
const authSubtitle = document.getElementById('auth-subtitle');
const authSubmitBtn = document.getElementById('auth-submit-btn');
const toggleModeBtn = document.getElementById('toggle-mode-btn');
const toggleText = document.getElementById('toggle-text');
const emailInput = document.getElementById('email');
const passwordInput = document.getElementById('password');
const authError = document.getElementById('auth-error');

// DOM Elements for index.html (Dashboard)
const signinNav = document.getElementById('nav-signin');
const signupNav = document.getElementById('nav-signup');
const userProfileNav = document.getElementById('nav-user-profile');
const userAvatar = document.getElementById('user-avatar');
const logoutBtn = document.getElementById('nav-logout');

// ── MOCK AUTHENTICATION SYSTEM (Local Storage) ─────────────────────
// Simulating Firebase's behavior
const authStateCallbacks = [];

function onAuthStateChanged(callback) {
    authStateCallbacks.push(callback);
    const currentUser = JSON.parse(localStorage.getItem('tracex_currentUser'));
    callback(currentUser);
}

function notifyAuthStateChanged() {
    const currentUser = JSON.parse(localStorage.getItem('tracex_currentUser'));
    authStateCallbacks.forEach(cb => cb(currentUser));
}

// Simulate network delay
const delay = (ms) => new Promise(res => setTimeout(res, ms));

async function signInWithEmailAndPassword(email, password) {
    await delay(800);
    const users = JSON.parse(localStorage.getItem('tracex_users') || '[]');
    let user = users.find(u => u.email === email && u.password === password);
    
    if (!user) {
        // Mock fallback: For demo purposes, if the email already exists with a different password, throw an error
        if (users.find(u => u.email === email)) {
            throw new Error("auth/wrong-password");
        } else {
            // Auto-register to ensure the "sign in" process just works for any new email
            user = { email, password, uid: Date.now().toString() };
            users.push(user);
            localStorage.setItem('tracex_users', JSON.stringify(users));
        }
    }
    
    // Create a session without storing the password
    const sessionUser = { email: user.email, uid: user.uid };
    localStorage.setItem('tracex_currentUser', JSON.stringify(sessionUser));
    notifyAuthStateChanged();
    return { user: sessionUser };
}

async function createUserWithEmailAndPassword(email, password) {
    await delay(1000);
    if (password.length < 6) {
        throw new Error("auth/weak-password");
    }
    
    const users = JSON.parse(localStorage.getItem('tracex_users') || '[]');
    if (users.find(u => u.email === email)) {
        throw new Error("auth/email-already-in-use");
    }
    
    const newUser = { email, password, uid: Date.now().toString() };
    users.push(newUser);
    localStorage.setItem('tracex_users', JSON.stringify(users));
    
    // Create a session without storing the password
    const sessionUser = { email: newUser.email, uid: newUser.uid };
    localStorage.setItem('tracex_currentUser', JSON.stringify(sessionUser));
    notifyAuthStateChanged();
    return { user: sessionUser };
}

async function signOut() {
    await delay(300);
    localStorage.removeItem('tracex_currentUser');
    notifyAuthStateChanged();
}

// ── LOGIN PAGE LOGIC ──────────────────────────────────────────────
if (authForm) {
    let isLoginMode = true;

    // Check if URL specifies signup mode
    if (window.location.search.includes('mode=signup')) {
        toggleMode();
    }

    function toggleMode() {
        isLoginMode = !isLoginMode;
        if (isLoginMode) {
            authTitle.textContent = "SYSTEM LOGIN";
            authSubtitle.textContent = "SECURE TERMINAL ACCESS";
            authSubmitBtn.textContent = "SIGN IN";
            toggleText.textContent = "NO ACCESS GRANTED?";
            toggleModeBtn.textContent = "REQUEST ACCESS [SIGN UP]";
        } else {
            authTitle.textContent = "INITIALIZE USER";
            authSubtitle.textContent = "ESTABLISH SECURE CONNECTION";
            authSubmitBtn.textContent = "REGISTER";
            toggleText.textContent = "CONNECTION ESTABLISHED?";
            toggleModeBtn.textContent = "AUTHENTICATE [SIGN IN]";
        }
        authError.style.display = 'none';
        emailInput.value = '';
        passwordInput.value = '';
    }

    toggleModeBtn.addEventListener('click', toggleMode);

    authForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const email = emailInput.value.trim();
        const password = passwordInput.value;
        
        if (!email || !password) {
            showError("Please fill in all fields.");
            return;
        }

        try {
            if (authLoading) authLoading.classList.add('active');
            authError.style.display = 'none';
            
            if (isLoginMode) {
                await signInWithEmailAndPassword(email, password);
                console.log("User signed in (Mock)");
            } else {
                await createUserWithEmailAndPassword(email, password);
                console.log("User signed up (Mock)");
            }
            
            // Redirect to dashboard on success
            window.location.href = 'index.html';
        } catch (error) {
            console.error("Authentication Error:", error);
            showError(getFriendlyErrorMessage(error.message) || error.message);
        } finally {
            if (authLoading) authLoading.classList.remove('active');
        }
    });

    function showError(message) {
        authError.textContent = message;
        authError.style.display = 'block';
    }

    function getFriendlyErrorMessage(errorCode) {
        switch (errorCode) {
            case 'auth/invalid-email': return "Invalid email address.";
            case 'auth/user-disabled': return "This account has been disabled.";
            case 'auth/user-not-found': return "No account found with this email.";
            case 'auth/wrong-password': return "Incorrect password.";
            case 'auth/email-already-in-use': return "An account already exists with this email.";
            case 'auth/weak-password': return "Password should be at least 6 characters.";
            case 'auth/invalid-credential': return "Invalid login credentials. Please check your email and password.";
            default: return null;
        }
    }

    // If user is already logged in and navigates to login.html, redirect them
    onAuthStateChanged((user) => {
        // Wait until it's rendered, to prevent loops if we're unmounting
        if (user) {
            window.location.href = 'index.html';
        }
    });
}

// ── INDEX PAGE (DASHBOARD) LOGIC ──────────────────────────────────
// Update the navbar dynamically based on Auth state
onAuthStateChanged((user) => {
    if (signinNav && signupNav && userProfileNav) {
        if (user) {
            // User is signed in
            signinNav.style.display = 'none';
            signupNav.style.display = 'none';
            
            userProfileNav.style.display = 'flex';
            if (userAvatar) {
                // Generate a generic avatar from their email
                userAvatar.src = user.photoURL || `https://ui-avatars.com/api/?name=${user.email ? user.email.charAt(0) : 'U'}&background=3b82f6&color=fff&size=128`;
            }
        } else {
            // User is signed out
            signinNav.style.display = 'inline-flex';
            signupNav.style.display = 'inline-flex';
            userProfileNav.style.display = 'none';
        }
    }
});

if (logoutBtn) {
    logoutBtn.addEventListener('click', async (e) => {
        e.preventDefault();
        try {
            await signOut();
            console.log("User signed out (Mock)");
            // Optional: reload the page or navigate away
            window.location.reload();
        } catch (error) {
            console.error("Sign Out Error", error);
        }
    });
}
