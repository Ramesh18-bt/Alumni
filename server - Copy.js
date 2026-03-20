const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(helmet());
app.use(cors());
app.use(express.json());
app.use(express.static('public'));

// Rate limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100 // limit each IP to 100 requests per windowMs
});
app.use(limiter);

// File upload configuration
const storage = multer.diskStorage({
  destination: function (req, file, cb) {
    // Create uploads directory if it doesn't exist
    const uploadDir = 'public/uploads/';
    if (!fs.existsSync(uploadDir)) {
      fs.mkdirSync(uploadDir, { recursive: true });
    }
    cb(null, uploadDir);
  },
  filename: function (req, file, cb) {
    const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
    cb(null, 'profile-' + uniqueSuffix + path.extname(file.originalname));
  }
});

const upload = multer({
  storage: storage,
  limits: {
    fileSize: 5 * 1024 * 1024 // 5MB limit
  },
  fileFilter: function (req, file, cb) {
    if (file.mimetype.startsWith('image/')) {
      cb(null, true);
    } else {
      cb(new Error('Only image files are allowed!'), false);
    }
  }
});

// MongoDB connection
const MONGODB_URI = process.env.MONGODB_URI || 'mongodb://localhost:27017/bgmit-alumni';
mongoose.connect(MONGODB_URI, {
  useNewUrlParser: true,
  useUnifiedTopology: true,
})
.then(() => console.log('✅ Connected to MongoDB'))
.catch(err => console.error('❌ MongoDB connection error:', err));

// Alumni Schema
const alumniSchema = new mongoose.Schema({
  firstName: {
    type: String,
    required: true,
    trim: true
  },
  lastName: {
    type: String,
    required: true,
    trim: true
  },
  email: {
    type: String,
    required: true,
    unique: true,
    lowercase: true,
    trim: true
  },
  password: {
    type: String,
    required: true,
    minlength: 6
  },
  graduationYear: {
    type: Number,
    required: true,
    min: 2010,
    max: new Date().getFullYear() + 2
  },
  department: {
    type: String,
    required: true,
    trim: true
  },
  position: {
    type: String,
    default: 'Alumni',
    trim: true
  },
  company: {
    type: String,
    trim: true
  },
  jobTitle: {
    type: String,
    trim: true
  },
  location: {
    type: String,
    trim: true
  },
  phone: {
    type: String,
    trim: true
  },
  linkedin: {
    type: String,
    trim: true
  },
  interests: [{
    type: String,
    trim: true
  }],
  bio: {
    type: String,
    trim: true
  },
  profileImageUrl: {
    type: String,
    default: ''
  },
  isActive: {
    type: Boolean,
    default: true
  },
  lastLogin: {
    type: Date,
    default: Date.now
  }
}, {
  timestamps: true
});

// Index for search functionality
alumniSchema.index({ 
  firstName: 'text', 
  lastName: 'text', 
  department: 'text', 
  position: 'text',
  company: 'text',
  location: 'text'
});

const Alumni = mongoose.model('Alumni', alumniSchema);

// JWT Secret
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key-here-change-in-production';

// Authentication middleware
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ error: 'Access token required' });
  }

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ error: 'Invalid or expired token' });
    }
    req.user = user;
    next();
  });
};

// Routes

// Health check endpoint
app.get('/api/health', (req, res) => {
  res.json({ 
    status: 'OK', 
    message: 'BGMIT Alumni API is running',
    timestamp: new Date().toISOString()
  });
});

// Register endpoint
app.post('/api/register', async (req, res) => {
  try {
    const { firstName, lastName, email, password, gradYear, department } = req.body;

    // Validation
    if (!firstName || !lastName || !email || !password || !gradYear || !department) {
      return res.status(400).json({ error: 'All fields are required' });
    }

    if (password.length < 6) {
      return res.status(400).json({ error: 'Password must be at least 6 characters long' });
    }

    // Check if user already exists
    const existingAlumni = await Alumni.findOne({ email });
    if (existingAlumni) {
      return res.status(400).json({ error: 'Alumni with this email already exists' });
    }

    // Hash password
    const hashedPassword = await bcrypt.hash(password, 12);

    // Create new alumni
    const alumni = new Alumni({
      firstName,
      lastName,
      email,
      password: hashedPassword,
      graduationYear: gradYear,
      department
    });

    await alumni.save();

    // Generate JWT token
    const token = jwt.sign(
      { 
        userId: alumni._id,
        email: alumni.email 
      }, 
      JWT_SECRET, 
      { expiresIn: '24h' }
    );

    // Return user data (without password)
    const userData = {
      _id: alumni._id,
      firstName: alumni.firstName,
      lastName: alumni.lastName,
      email: alumni.email,
      graduationYear: alumni.graduationYear,
      department: alumni.department,
      position: alumni.position,
      company: alumni.company,
      location: alumni.location,
      phone: alumni.phone,
      linkedin: alumni.linkedin,
      interests: alumni.interests,
      bio: alumni.bio,
      profileImageUrl: alumni.profileImageUrl
    };

    res.status(201).json({
      message: 'Alumni registered successfully',
      token,
      user: userData
    });

  } catch (error) {
    console.error('Registration error:', error);
    res.status(500).json({ error: 'Internal server error during registration' });
  }
});

// Login endpoint
app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    // Validation
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }

    // Find alumni
    const alumni = await Alumni.findOne({ email, isActive: true });
    if (!alumni) {
      return res.status(400).json({ error: 'Invalid email or password' });
    }

    // Check password
    const isPasswordValid = await bcrypt.compare(password, alumni.password);
    if (!isPasswordValid) {
      return res.status(400).json({ error: 'Invalid email or password' });
    }

    // Update last login
    alumni.lastLogin = new Date();
    await alumni.save();

    // Generate JWT token
    const token = jwt.sign(
      { 
        userId: alumni._id,
        email: alumni.email 
      }, 
      JWT_SECRET, 
      { expiresIn: '24h' }
    );

    // Return user data (without password)
    const userData = {
      _id: alumni._id,
      firstName: alumni.firstName,
      lastName: alumni.lastName,
      email: alumni.email,
      graduationYear: alumni.graduationYear,
      department: alumni.department,
      position: alumni.position,
      company: alumni.company,
      location: alumni.location,
      phone: alumni.phone,
      linkedin: alumni.linkedin,
      interests: alumni.interests,
      bio: alumni.bio,
      profileImageUrl: alumni.profileImageUrl
    };

    res.json({
      message: 'Login successful',
      token,
      user: userData
    });

  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ error: 'Internal server error during login' });
  }
});

// Get all alumni (with pagination and filtering)
app.get('/api/alumni', async (req, res) => {
  try {
    const { search, year, department, page = 1, limit = 6 } = req.query;
    
    // Build filter object
    let filter = { isActive: true };
    
    // Text search
    if (search) {
      filter.$or = [
        { firstName: { $regex: search, $options: 'i' } },
        { lastName: { $regex: search, $options: 'i' } },
        { department: { $regex: search, $options: 'i' } },
        { position: { $regex: search, $options: 'i' } },
        { company: { $regex: search, $options: 'i' } }
      ];
    }
    
    // Graduation year filter
    if (year) {
      filter.graduationYear = parseInt(year);
    }
    
    // Department filter
    if (department) {
      filter.department = new RegExp(department, 'i');
    }

    // Calculate pagination
    const skip = (parseInt(page) - 1) * parseInt(limit);
    
    // Get alumni with pagination
    const alumni = await Alumni.find(filter)
      .select('-password')
      .sort({ firstName: 1, lastName: 1 })
      .skip(skip)
      .limit(parseInt(limit));

    // Get total count for pagination
    const totalAlumni = await Alumni.countDocuments(filter);

    res.json({
      alumni,
      totalAlumni,
      totalPages: Math.ceil(totalAlumni / parseInt(limit)),
      currentPage: parseInt(page)
    });

  } catch (error) {
    console.error('Get alumni error:', error);
    res.status(500).json({ error: 'Failed to fetch alumni data' });
  }
});

// Get single alumni profile
app.get('/api/alumni/:id', async (req, res) => {
  try {
    const alumni = await Alumni.findById(req.params.id).select('-password');
    
    if (!alumni || !alumni.isActive) {
      return res.status(404).json({ error: 'Alumni profile not found' });
    }

    res.json(alumni);
  } catch (error) {
    console.error('Get alumni profile error:', error);
    res.status(500).json({ error: 'Failed to fetch alumni profile' });
  }
});

// Update alumni profile
app.put('/api/alumni/:id', authenticateToken, upload.single('profileImage'), async (req, res) => {
  try {
    // Check if user is updating their own profile
    if (req.params.id !== req.user.userId) {
      return res.status(403).json({ error: 'You can only update your own profile' });
    }

    const updates = { ...req.body };

    // Handle interests array
    if (updates.interests) {
      if (typeof updates.interests === 'string') {
        updates.interests = updates.interests.split(',').map(interest => interest.trim()).filter(interest => interest);
      }
    }

    // Handle file upload
    if (req.file) {
      updates.profileImageUrl = `/uploads/${req.file.filename}`;
    }

    // Handle graduation year conversion
    if (updates.gradYear) {
      updates.graduationYear = parseInt(updates.gradYear);
      delete updates.gradYear;
    }

    // Remove fields that shouldn't be updated
    delete updates.email;
    delete updates.password;

    const alumni = await Alumni.findByIdAndUpdate(
      req.params.id,
      updates,
      { new: true, runValidators: true }
    ).select('-password');

    if (!alumni) {
      return res.status(404).json({ error: 'Alumni profile not found' });
    }

    res.json({
      message: 'Profile updated successfully',
      alumni
    });

  } catch (error) {
    console.error('Update profile error:', error);
    res.status(500).json({ error: 'Failed to update profile' });
  }
});

// Change password endpoint
app.put('/api/alumni/:id/password', authenticateToken, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;

    // Check if user is updating their own password
    if (req.params.id !== req.user.userId) {
      return res.status(403).json({ error: 'You can only change your own password' });
    }

    // Validation
    if (!currentPassword || !newPassword) {
      return res.status(400).json({ error: 'Current password and new password are required' });
    }

    if (newPassword.length < 6) {
      return res.status(400).json({ error: 'New password must be at least 6 characters long' });
    }

    // Find alumni
    const alumni = await Alumni.findById(req.params.id);
    if (!alumni) {
      return res.status(404).json({ error: 'Alumni not found' });
    }

    // Verify current password
    const isCurrentPasswordValid = await bcrypt.compare(currentPassword, alumni.password);
    if (!isCurrentPasswordValid) {
      return res.status(400).json({ error: 'Current password is incorrect' });
    }

    // Hash new password
    const hashedNewPassword = await bcrypt.hash(newPassword, 12);

    // Update password
    alumni.password = hashedNewPassword;
    await alumni.save();

    res.json({ message: 'Password changed successfully' });

  } catch (error) {
    console.error('Change password error:', error);
    res.status(500).json({ error: 'Failed to change password' });
  }
});

// Forgot password endpoint
app.post('/api/forgot-password', async (req, res) => {
  try {
    const { email } = req.body;

    if (!email) {
      return res.status(400).json({ error: 'Email is required' });
    }

    // Check if user exists
    const alumni = await Alumni.findOne({ email, isActive: true });
    if (!alumni) {
      // For security, don't reveal if email exists or not
      return res.json({ message: 'If the email exists, a password reset link has been sent' });
    }

    // In a real application, you would:
    // 1. Generate a reset token
    // 2. Send an email with reset link
    // 3. Store the token in database with expiration

    // For demo purposes, we'll just return success
    res.json({ 
      message: 'If the email exists, a password reset link has been sent',
      // In production, you wouldn't return this:
      demoNote: 'In production, an email would be sent with reset instructions'
    });

  } catch (error) {
    console.error('Forgot password error:', error);
    res.status(500).json({ error: 'Failed to process password reset request' });
  }
});

// Get current user profile
app.get('/api/me', authenticateToken, async (req, res) => {
  try {
    const alumni = await Alumni.findById(req.user.userId).select('-password');
    
    if (!alumni) {
      return res.status(404).json({ error: 'User not found' });
    }

    res.json(alumni);
  } catch (error) {
    console.error('Get current user error:', error);
    res.status(500).json({ error: 'Failed to fetch user data' });
  }
});

// Delete alumni profile (HARD DELETE - completely remove from database)
app.delete('/api/alumni/:id', authenticateToken, async (req, res) => {
  try {
    // Check if user is deleting their own profile
    if (req.params.id !== req.user.userId) {
      return res.status(403).json({ error: 'You can only delete your own profile' });
    }

    const alumni = await Alumni.findById(req.params.id);
    
    if (!alumni) {
      return res.status(404).json({ error: 'Alumni profile not found' });
    }

    // Delete profile image file if exists
    if (alumni.profileImageUrl && alumni.profileImageUrl.startsWith('/uploads/')) {
      const filename = alumni.profileImageUrl.split('/').pop();
      const filePath = path.join(__dirname, 'public/uploads', filename);
      
      // Delete file asynchronously
      if (fs.existsSync(filePath)) {
        fs.unlink(filePath, (err) => {
          if (err) {
            console.error('Failed to delete profile image:', err);
          } else {
            console.log('Profile image deleted successfully');
          }
        });
      }
    }

    // Delete the alumni record from database
    await Alumni.findByIdAndDelete(req.params.id);

    res.json({ 
      message: 'Profile deleted successfully',
      deleted: true 
    });

  } catch (error) {
    console.error('Delete profile error:', error);
    res.status(500).json({ error: 'Failed to delete profile' });
  }
});

// Serve uploaded files
app.use('/uploads', express.static(path.join(__dirname, 'public/uploads')));

// Error handling middleware
app.use((error, req, res, next) => {
  console.error('Error:', error);
  
  if (error instanceof multer.MulterError) {
    if (error.code === 'LIMIT_FILE_SIZE') {
      return res.status(400).json({ error: 'File too large. Maximum size is 5MB.' });
    }
  }
  
  if (error.message === 'Only image files are allowed!') {
    return res.status(400).json({ error: 'Only image files are allowed' });
  }
  
  res.status(500).json({ error: 'Something went wrong!' });
});

// 404 handler for API routes
app.use('/api/*', (req, res) => {
  res.status(404).json({ error: 'API endpoint not found' });
});

// Serve frontend for all other routes (for SPA)
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Start server
app.listen(PORT, () => {
  console.log(`🚀 BGMIT Alumni Server running on port ${PORT}`);
  console.log(`📊 API available at http://localhost:${PORT}/api`);
  console.log(`❤️  Health check: http://localhost:${PORT}/api/health`);
  console.log(`🌐 Frontend available at http://localhost:${PORT}`);
});