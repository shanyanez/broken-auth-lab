#  Broken Authentication Lab

> **Learn authentication vulnerabilities through hands-on exploitation in a safe, controlled environment**

This lab demonstrates common authentication security flaws found in web applications. This is a personal project.

## Learning Objectives

By completing this lab, you will:
- **Identify** common authentication vulnerabilities
- **Exploit** weak password hashing algorithms
- **Bypass** session management controls
- **Understand** access control flaws
- **Practice** secure authentication implementation
- **Learn** OWASP Top 10 security concepts

## Vulnerabilities Included

### 1. **Weak Password Hashing** 
- MD5 hashing (cryptographically broken)
- No salt or pepper implementation

### 2. **Predictable Session IDs**
- Session IDs generated using predictable algorithms
- Vulnerable to session hijacking attacks

### 3. **Broken Access Control**
- Any authenticated user can access admin panel
- Missing role-based access controls

### 4. **Password Reset Vulnerabilities**
- Reset tokens never expire
- Information disclosure in reset process

### 5. **Weak Security Configuration**
- Hardcoded weak secret keys
- Debug mode enabled in production

### 6. **API Information Disclosure**
- User data exposed through API endpoints
- No proper authentication checks

## 🛠️ Setup Instructions

### Prerequisites
- Python 3.7+
- pip package manager
- Basic understanding of web security concepts

### Quick Start

1. **Clone and navigate to the lab directory**
   ```bash
   cd broken-auth-lab
   ```

2. **Set up the vulnerable application**
   ```bash
   cd vulnerable
   python3 -m venv .venv
   source .venv/bin/activate  # On Windows: .venv\Scripts\activate
   pip install --upgrade pip
   pip install -r requirements.txt
   ```

3. **Run the vulnerable application**
   ```bash
   python app.py
   ```

4. **Access the lab**
   - Open your browser and navigate to: `http://127.0.0.1:5001`
   - Default admin credentials: `admin` / `password123`

## Lab Exercises

### Exercise 1: Password Cracking
- **Objective**: Crack the admin password using MD5 vulnerabilities
- **Hint**: MD5 hashes can be reversed using rainbow tables

### Exercise 2: Session Hijacking
- **Objective**: Predict and hijack user sessions
- **Hint**: Analyze the `predictable_session_id()` function

### Exercise 3: Access Control Bypass
- **Objective**: Access the admin panel without admin privileges
- **Hint**: Check the admin route implementation

### Exercise 4: Password Reset Exploitation
- **Objective**: Exploit the password reset functionality
- **Hint**: Reset tokens don't expire

### Exercise 5: API Enumeration
- **Objective**: Discover and exploit API endpoints
- **Hint**: Check for information disclosure

## Secure Version

After exploring the vulnerabilities, examine the `secure/` directory to see:
- Proper password hashing with bcrypt
- Secure session management
- Role-based access controls
- Secure password reset implementation
- API authentication and authorization

## Additional Resources

- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [MD5 Collision Attacks](https://en.wikipedia.org/wiki/MD5#Security)
- [Flask Security Best Practices](https://flask-security.readthedocs.io/)

## Important Notes

- **This lab is intentionally vulnerable** - never deploy in production
- **Use only in isolated environments** for educational purposes
- **Follow responsible disclosure** practices in real-world scenarios
- **Respect privacy** and only test on systems you own or have permission to test

## Important!
This project is for educational purposes only. Use responsibly and ethically.

---
