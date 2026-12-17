/**
 * Centralized error handling middleware and custom error class.
 */

// ─── Custom application error with HTTP status code ───
class AppError extends Error {
  /**
   * @param {string} message - Human-readable error message.
   * @param {number} statusCode - HTTP status code (default 500).
   */
  constructor(message, statusCode = 500) {
    super(message);
    this.statusCode = statusCode;
    this.isOperational = true; // distinguishes expected errors from bugs
    Error.captureStackTrace(this, this.constructor);
  }
}

// ─── 404 handler — catches requests that matched no route ───
const notFoundHandler = (req, res, next) => {
  next(new AppError(`Route not found: ${req.method} ${req.originalUrl}`, 404));
};

// ─── Global error handler middleware ───
const globalErrorHandler = (err, req, res, _next) => {
  // Default to 500 if no status code is set
  err.statusCode = err.statusCode || 500;

  // Mongoose validation error → 400
  if (err.name === 'ValidationError') {
    const messages = Object.values(err.errors).map((e) => e.message);
    err.statusCode = 400;
    err.message = `Validation failed: ${messages.join('. ')}`;
  }

  // Mongoose bad ObjectId → 400
  if (err.name === 'CastError' && err.kind === 'ObjectId') {
    err.statusCode = 400;
    err.message = 'Invalid resource ID format';
  }

  // Mongoose duplicate key → 409
  if (err.code === 11000) {
    const field = Object.keys(err.keyValue).join(', ');
    err.statusCode = 409;
    err.message = `Duplicate value for field(s): ${field}`;
  }

  // Log full error in development
  if (process.env.NODE_ENV === 'development') {
    console.error('[ERROR]', err);
  }

  res.status(err.statusCode).json({
    success: false,
    error: {
      message: err.message || 'Internal Server Error',
      ...(process.env.NODE_ENV === 'development' && { stack: err.stack }),
    },
  });
};

module.exports = { AppError, notFoundHandler, globalErrorHandler };
