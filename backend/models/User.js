const mongoose = require('mongoose');
const {
  DEFAULT_ORGANIZATION_ID,
  ROLES,
  ORGANIZATION_ID_PATTERN,
} = require('../organizations');

const userSchema = new mongoose.Schema({
  username: {
    type: String,
    required: true,
    unique: true,
    trim: true,
    minlength: 3,
  },
  email: {
    type: String,
    required: true,
    unique: true,
    trim: true,
    lowercase: true,
  },
  passwordHash: {
    type: String,
    required: true,
  },
  role: {
    type: String,
    enum: ROLES,
    lowercase: true,
    trim: true,
    default: 'operator',
  },
  organizationId: {
    type: String,
    required: true,
    trim: true,
    match: ORGANIZATION_ID_PATTERN,
    default: DEFAULT_ORGANIZATION_ID,
  },
  isActive: {
    type: Boolean,
    default: true,
  },
  // Both active spellings and the disable timestamp exist in legacy records.
  // Keep all three in the schema so strict-mode persistence cannot silently
  // re-enable a migrated identity by discarding its disabled representation.
  active: {
    type: Boolean,
  },
  disabledAt: {
    type: Date,
  },
  createdAt: {
    type: Date,
    default: Date.now,
  },
  updatedAt: {
    type: Date,
    default: Date.now,
  },
}, {
  // Models are imported before connectDB(). With buffering disabled, Mongoose
  // auto-init can otherwise reject before the native Db exists. Startup creates
  // the collection and indexes explicitly after the connection is ready.
  autoCreate: false,
  autoIndex: false,
});

userSchema.index({ organizationId: 1, role: 1 });

module.exports = mongoose.model('User', userSchema);

