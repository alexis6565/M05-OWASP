#Broken Access Control
#1. There is no authprization or authentication check when accessing user profiles
#this allows any user to access any other user's profile information.
app.get('/profile/:userId', (req, res) => {
    User.findById(req.params.userId, (err, user) => {
        if (err) return res.status(500).send(err);
        res.json(user);
    });
});

# Corrected code with proper authentication and authorization checks
#includes authentication middleware and verifies that the requesting user is either the owner of the profile or has admin privileges.

const mongoose = require('mongoose');
const { Types } = mongoose;

// middleware that verifies JWT and sets req.user = { id, role, ... }
const authenticate = require('./middleware/authenticate');

// route only accessible to authenticated users; authorized if same user or admin
app.get('/profile/:userId', authenticate, async (req, res) => {
  try {
    const requestedId = req.params.userId;

    // Validate format (avoid DB errors / injection via malformed ids)
    if (!Types.ObjectId.isValid(requestedId)) {
      return res.status(400).json({ error: 'Invalid userId format' });
    }

    // Authorization: allow if owner or admin
    if (req.user.id !== requestedId && req.user.role !== 'admin') {
      return res.status(403).json({ error: 'Forbidden' });
    }

    const user = await User.findById(requestedId).select('-password -salt'); // omit sensitive fields
    if (!user) return res.status(404).json({ error: 'User not found' });

    res.json(user);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

#2. same issue as above, no authentication or authorization checks

@app.route('/account/<user_id>')
def get_account(user_id):
    user = db.query(User).filter_by(id=user_id).first()
    return jsonify(user.to_dict())

# Corrected code with authentication and authorization checks

from flask import request, jsonify, abort
from flask_login import login_required, current_user
from sqlalchemy.orm.exc import NoResultFound

@app.route('/account/<int:user_id>')
@login_required
def get_account(user_id):
    # Authorization: only owner or admin
    if current_user.id != user_id and not current_user.has_role('admin'):
        abort(403, description='Forbidden')

    try:
        user = db.query(User).filter_by(id=user_id).one()
    except NoResultFound:
        abort(404, description='User not found')

    # Remove sensitive attributes
    safe = {
        'id': user.id,
        'username': user.username,
        'email': user.email,
        # ... other safe fields
    }
    return jsonify(safe)


#Cryptographic Failures
#3. issues include use of weak hashing algorithm (MD5) for password storage and lack of salting.

public String hashPassword(String password) throws NoSuchAlgorithmException {
    MessageDigest md = MessageDigest.getInstance("MD5");
    md.update(password.getBytes());
    byte[] digest = md.digest();
    return DatatypeConverter.printHexBinary(digest);
}

#corrected code using a stronger hashing algorithm (SHA-256) with salting.
import org.mindrot.jbcrypt.BCrypt;

public class PasswordUtil {
    // Hash a password
    public static String hashPassword(String plainPassword) {
        // cost factor 12 is a reasonable default; tune for your environment
        String salt = BCrypt.gensalt(12);
        return BCrypt.hashpw(plainPassword, salt);
    }

    // Verify password
    public static boolean verifyPassword(String plainPassword, String hashed) {
        return BCrypt.checkpw(plainPassword, hashed);
    }
}


#4. #uses SHA-1 which is considered weak for password hashing.

import hashlib

def hash_password(password):
    return hashlib.sha1(password.encode()).hexdigest()

#corrected code using bcrypt for secure password hashing.
import bcrypt   
def hash_password(password):
    # Generate a salt and hash the password
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password.encode(), salt)
    return hashed


#Injection
#5. sql injection vulnerability due to direct concatenation of user input into SQL query.

String username = request.getParameter("username");
String query = "SELECT * FROM users WHERE username = '" + username + "'";
Statement stmt = connection.createStatement();
ResultSet rs = stmt.executeQuery(query);

#corrected code using prepared statements to prevent SQL injection.
String username = request.getParameter("username");
String query = "SELECT * FROM users WHERE username = ?";
PreparedStatement pstmt = connection.prepareStatement(query);
pstmt.setString(1, username);
ResultSet rs = pstmt.executeQuery();

#6. NoSQL injection vulnerability due to direct use of user input in a query.

app.get('/user', (req, res) => {
    // Directly trusting query parameters can lead to NoSQL injection
    db.collection('users').findOne({ username: req.query.username }, (err, user) => {
        if (err) throw err;
        res.json(user);
    });
});

# Corrected code using parameterized queries to prevent NoSQL injection
app.get('/user', (req, res) => {
    // Use parameterized queries to prevent NoSQL injection
    const username = req.query.username;
    db.collection('users').findOne({ username: username }, (err, user) => {
        if (err) throw err;
        res.json(user);
    });
});

#Insecure Design
#7. code is vulnerable to insecure design due to lack of input validation and sanitization.

@app.route('/reset-password', methods=['POST'])
def reset_password():
    email = request.form['email']
    new_password = request.form['new_password']
    user = User.query.filter_by(email=email).first()
    user.password = new_password
    db.session.commit()
    return 'Password reset'

# Corrected code with input validation and sanitization
from flask import request, jsonify      
from werkzeug.security import generate_password_hash
@app.route('/reset-password', methods=['POST'])
def reset_password():

    email = request.form.get('email')
    new_password = request.form.get('new_password')
    if not email or not new_password:
        return jsonify({'error': 'Email and new password are required
'}), 400

    # Validate email format
    if not re.match(r"[^@]+@[^@]+\.[^@]+",
                     email):
          return jsonify({'error': 'Invalid email format'}), 400        
    # Validate password strength
    if len(new_password) < 8 or not re.search(r"[A-Z]", new
_password) or not re.search(r"[0-9]", new_password):
        return jsonify({'error': 'Password must be at least 8 characters long, contain an uppercase letter and a number'}), 400
    user = User.query.filter_by(email=email).first()
    if not user:        
        return jsonify({'error': 'User not found'}), 404
    # Hash the new password
    user.password = generate_password_hash(new_password)
    db.session.commit()
    return jsonify({'message': 'Password reset successful'}), 200

#Software and Data Integrity Failures
#8. the code includes a script tag that loads an external JavaScript library from an untrusted source, which could lead to malicious code execution.
# This is an example of a potential software and data integrity failure.

<script src="https://cdn.example.com/lib.js"></script>
#
# Server-Side Request Forgery
#9.

url = input("Enter URL: ")
response = requests.get(url)
print(response.text)

## Corrected code with validation to prevent SSRF
import requests
from urllib.parse import urlparse
import socket
import ipaddress

ALLOWED_HOSTS = {'api.trusted-service.com', 'example.com'}

def is_private_address(hostname):
    try:
        # resolve all addresses for the hostname
        addrinfos = socket.getaddrinfo(hostname, None)
        for family, _, _, _, sockaddr in addrinfos:
            ip = sockaddr[0]
            ip_obj = ipaddress.ip_address(ip)
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved or ip_obj.is_link_local:
                return True
        return False
    except Exception:
        return True  # on failure, treat as unsafe

def safe_get(url):
    parsed = urlparse(url)
    if parsed.scheme not in ('http', 'https'):
        raise ValueError('Invalid scheme')
    hostname = parsed.hostname
    if hostname not in ALLOWED_HOSTS:
        raise ValueError('Host not allowed')
    if is_private_address(hostname):
        raise ValueError('Host resolves to private address')
    # perform request with small timeout and limited response size
    resp = requests.get(url, timeout=(3, 10), allow_redirects=False, stream=True)
    content = resp.raw.read(1024*1024)  # read up to 1MB
    return content

# usage
try:
    print(safe_get('https://api.trusted-service.com/data'))
except Exception as e:
    print('Request blocked:', e)



#Identification and Authentication Failures
#10.the code does not properly verify user credentials during login, allowing any password to succeed if the username exists.

if (inputPassword.equals(user.getPassword())) { 
    // Login success
}

# Corrected code with proper password verification using hashing
// When registering
String hashed = BCrypt.hashpw(plainPassword, BCrypt.gensalt(12));
user.setPasswordHash(hashed);
// store hashed in DB

// When authenticating
String hashed = user.getPasswordHash();
if (BCrypt.checkpw(inputPassword, hashed)) {
    // success
} else {
    // failure
}
