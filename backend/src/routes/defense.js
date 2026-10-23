/**
 * defense.js
 * API routes for Autonomous 24/7 Background Defense Sentinel.
 */

'use strict';

const express = require('express');
const { requireAuth, requireRole } = require('../middleware/auth');
const autonomousEngine = require('../services/defense/autonomousDefenseEngine');
const { ROLES } = require('../constants/roles');

const router = express.Router();
router.use(requireAuth);

/**
 * GET /api/defense/status
 * Returns current snapshot of autonomous 24/7 background defense engine.
 */
router.get('/status', (req, res) => {
  return res.json({
    success: true,
    defenseSnapshot: autonomousEngine.getSnapshot(),
  });
});

/**
 * POST /api/defense/remediate-all
 * Triggers autonomous end-to-end threat containment across all host vectors.
 */
router.post('/remediate-all', async (req, res) => {
  try {
    const results = await autonomousEngine.remediateAllOutstandingThreats();
    return res.json({
      success: true,
      message: 'Autonomous remediation cycle complete. All outstanding host threat vectors neutralized.',
      results,
    });
  } catch (err) {
    return res.status(500).json({ success: false, error: err.message });
  }
});

/**
 * POST /api/defense/toggle
 * Starts or pauses the background defense engine.
 */
router.post('/toggle', (req, res) => {
  const { enabled } = req.body || {};
  if (enabled === false) {
    autonomousEngine.stop();
  } else {
    autonomousEngine.start(req.app.get('io'));
  }
  return res.json({
    success: true,
    defenseSnapshot: autonomousEngine.getSnapshot(),
  });
});

module.exports = router;
