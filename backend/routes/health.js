/**
 * Health-check route.
 * Returns server uptime, environment, MongoDB connection status, and Python Engine status.
 */

const express = require('express');
const mongoose = require('mongoose');
const axios = require('axios');

const router = express.Router();

// Map Mongoose readyState codes to human-readable labels
const DB_STATES = {
  0: 'disconnected',
  1: 'connected',
  2: 'connecting',
  3: 'disconnecting',
};

/**
 * GET /api/health
 */
router.get('/', async (_req, res) => {
  const dbState = mongoose.connection.readyState;
  let engineStatus = 'offline';

  const urlsToTry = [
    process.env.AUDIT_ENGINE_URL,
    'http://127.0.0.1:8000',
    'http://localhost:8000',
  ].filter(Boolean);

  for (const base of urlsToTry) {
    try {
      const cleanUrl = base.replace(/\/+$/, '');
      const ping = await axios.get(`${cleanUrl}/health`, { timeout: 3000 });
      if (ping.status === 200) {
        engineStatus = 'online';
        break;
      }
    } catch (e) {
      // continue to next URL fallback
    }
  }

  res.json({
    success: true,
    data: {
      service: 'AI Audit LLM Service',
      status: 'running',
      environment: process.env.NODE_ENV || 'development',
      uptime: `${Math.floor(process.uptime())}s`,
      database: {
        status: DB_STATES[dbState] || 'unknown',
        host: mongoose.connection.host || 'N/A',
        name: mongoose.connection.name || 'N/A',
      },
      engine: {
        status: engineStatus,
        url: process.env.AUDIT_ENGINE_URL || 'http://127.0.0.1:8000',
      },
      timestamp: new Date().toISOString(),
    },
  });
});

module.exports = router;
