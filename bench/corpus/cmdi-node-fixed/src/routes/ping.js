const express = require('express');
const { execFile } = require('child_process');

const router = express.Router();

// A host name or IPv4 address. The first character cannot be '-', which ping
// would read as an option.
const HOST = /^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/;

/** Ping endpoint: runs a network ping to a user-supplied host. */
router.get('/ping', (req, res) => {
    const host = req.query.host || 'localhost';
    if (typeof host !== 'string' || !HOST.test(host)) {
        return res.status(400).json({ error: 'invalid host' });
    }

    execFile('ping', ['-c', '3', host], (error, stdout) => {
        if (error) {
            return res.status(500).json({ error: 'ping failed' });
        }
        res.json({ output: stdout });
    });
});

module.exports = router;
