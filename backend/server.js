// server.js
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const multer = require('multer');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const path = require('path');
const fs = require('fs');

const app = express();
app.use(cors());
app.use(express.json());

// Add this line
app.use(express.static(path.join(__dirname,'../../ frontend')));

// Setup MongoDB connection
mongoose.connect('mongodb://localhost:27017/certauth', {
  useNewUrlParser: true,
  useUnifiedTopology: true,
});

// Define user schema
const userSchema = new mongoose.Schema({
  username: String,
  email: String,
  passwordHash: String,
});
const User = mongoose.model('User', userSchema);

// Define certificate schema
const certSchema = new mongoose.Schema({
  userId: mongoose.Schema.Types.ObjectId,
  filename: String,
  originalname: String,
  verificationStatus: String,
});
const Certificate = mongoose.model('Certificate', certSchema);

// Multer setup for file uploads
const upload = multer({ dest: 'uploads/' });

// Secret for JWT
const JWT_SECRET = 'your_jwt_secret';

// Signup endpoint
app.post('/api/signup', async (req, res) => {
  const { username, email, password } = req.body;
  if(!username || !email || !password) return res.status(400).json({ message: 'Missing fields' });

  const existingUser = await User.findOne({ email });
  if (existingUser) return res.status(400).json({ message: 'Email already exists' });

  const passwordHash = await bcrypt.hash(password, 10);
  const user = new User({ username, email, passwordHash });
  await user.save();

  res.json({ message: 'User registered' });
});

// Login endpoint
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  const user = await User.findOne({ email });
  if (!user) return res.status(401).json({ message: 'Invalid credentials' });

  const isValid = await bcrypt.compare(password, user.passwordHash);
  if (!isValid) return res.status(401).json({ message: 'Invalid credentials' });

  const token = jwt.sign({ id: user._id, email: user.email }, JWT_SECRET, { expiresIn: '1d' });
  res.json({ token });
});

// Middleware to authenticate token
const authenticate = (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).json({ message: 'Missing token' });

  const token = authHeader.split(' ')[1];
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload;
    next();
  } catch {
    res.status(401).json({ message: 'Invalid token' });
  }
};

// Upload certificate endpoint
app.post('/api/upload', authenticate, upload.single('certificate'), async (req, res) => {
  if (!req.file) return res.status(400).json({ message: 'No file uploaded' });

  // Save file metadata in DB
  const cert = new Certificate({
    userId: req.user.id,
    filename: req.file.filename,
    originalname: req.file.originalname,
    verificationStatus: 'Pending',
  });
  await cert.save();

  res.json({ message: 'Certificate uploaded', certificateId: cert._id });
});

// Verify certificate endpoint (mock verification)
app.post('/api/verify', authenticate, async (req, res) => {
  const { certificateId } = req.body;
  const cert = await Certificate.findById(certificateId);
  if (!cert) return res.status(404).json({ message: 'Certificate not found' });

  // Mock verification logic - replace with AI engine call if any
  cert.verificationStatus = 'Verified Authentic';
  await cert.save();

  res.json({ status: cert.verificationStatus });
});

// Admin endpoint to get all certificates
app.get('/api/certificates', authenticate, async (req, res) => {
  const certs = await Certificate.find().populate('userId', 'email username');
  res.json(certs);
});

const PORT = process.env.PORT || 5500;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));