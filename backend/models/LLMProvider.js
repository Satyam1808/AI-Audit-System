/**
 * LLMProvider Mongoose Model
 *
 * Represents a registered LLM endpoint (OpenAI, Ollama, vLLM, etc.)
 * that users have already deployed. API keys are AES-encrypted at rest
 * and masked when serialised to JSON.
 */

const mongoose = require('mongoose');
const { encrypt, decrypt } = require('../middleware/encryption');
const { DEFAULT_ORGANIZATION_ID, ORGANIZATION_ID_PATTERN } = require('../organizations');

// ─── Schema Definition ───
const llmProviderSchema = new mongoose.Schema(
  {
    name: {
      type: String,
      required: [true, 'Display name is required'],
      trim: true,
      maxlength: [100, 'Name cannot exceed 100 characters'],
    },

    // Legacy documents without this field are treated as belonging only to the
    // deterministic default organization by the route-level tenancy filters.
    organizationId: {
      type: String,
      required: true,
      trim: true,
      match: ORGANIZATION_ID_PATTERN,
      default: DEFAULT_ORGANIZATION_ID,
    },

    provider: {
      type: String,
      required: [true, 'Provider type is required'],
      enum: {
        values: ['openai', 'anthropic', 'google', 'ollama', 'vllm', 'azure', 'custom'],
        message: '{VALUE} is not a supported provider type',
      },
    },

    baseUrl: {
      type: String,
      required: [true, 'Base URL is required'],
      trim: true,
    },

    apiKey: {
      type: String,
      default: '',
    },

    modelId: {
      type: String,
      required: [true, 'Model identifier is required'],
      trim: true,
    },

    description: {
      type: String,
      trim: true,
      maxlength: [500, 'Description cannot exceed 500 characters'],
      default: '',
    },

    isActive: {
      type: Boolean,
      default: true,
    },

    verifyTls: {
      type: Boolean,
      default: true,
    },

    maxTokens: {
      type: Number,
      default: 4096,
      min: [1, 'maxTokens must be at least 1'],
      max: [1000000, 'maxTokens cannot exceed 1,000,000'],
    },

    temperature: {
      type: Number,
      default: 0.7,
      min: [0, 'Temperature must be at least 0'],
      max: [2, 'Temperature cannot exceed 2'],
    },

    status: {
      type: String,
      enum: ['connected', 'disconnected', 'error', 'unknown'],
      default: 'unknown',
    },

    lastTestedAt: {
      type: Date,
    },

    lastError: {
      type: String,
      default: '',
    },

    usageCount: {
      type: Number,
      default: 0,
    },

    totalTokensUsed: {
      type: Number,
      default: 0,
    },

    tags: {
      type: [String],
      default: [],
    },
  },
  {
    timestamps: true, // adds createdAt and updatedAt
    // See User.js: startup prepares storage explicitly after connectDB().
    autoCreate: false,
    autoIndex: false,
  }
);

// ─── Indexes for common queries ───
llmProviderSchema.index({ organizationId: 1 });
llmProviderSchema.index({ provider: 1 });
llmProviderSchema.index({ status: 1 });
llmProviderSchema.index({ isActive: 1 });
llmProviderSchema.index({ tags: 1 });

// ─── Pre-save: encrypt the API key before persisting ───
llmProviderSchema.pre('save', function (next) {
  // Only re-encrypt when the apiKey field has been modified
  if (this.isModified('apiKey') && this.apiKey) {
    this.apiKey = encrypt(this.apiKey);
  }
  next();
});

// ─── Instance method: decrypt and return the raw API key ───
llmProviderSchema.methods.getDecryptedKey = function () {
  if (!this.apiKey) return '';
  // Missing/wrong keys and unauthenticated ciphertext must not degrade into an
  // apparently unconfigured provider. decrypt() raises a sanitized error.
  return decrypt(this.apiKey);
};

// ─── JSON transform: mask the API key in all responses ───
llmProviderSchema.set('toJSON', {
  virtuals: true,
  transform(_doc, ret) {
    // Mask configured API keys without decrypting or exposing any characters.
    if (ret.apiKey) {
      ret.apiKey = '••••••••';
    }
    // Remove Mongoose internals
    delete ret.__v;
    return ret;
  },
});

module.exports = mongoose.model('LLMProvider', llmProviderSchema);
