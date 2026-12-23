const express = require('express');
const { exec } = require('child_process');

const router = express.Router();

router.get('/ping', (req, res) => {
    const host = req.query.host || 'localhost';

    exec(`ping -c 3 ${host}`, (error, stdout, stderr) => {
        if (error) {
            return res.status(500).json({ error: stderr });
        }
        res.json({ output: stdout });
    });
});

router.get('/probe', (req, res) => {
    const host = req.query.host || 'localhost';
    const { spawn } = require('child_process');
    const ping = spawn('ping', ['-c', '3', host]);
    let output = '';
    ping.stdout.on('data', (data) => { output += data; });
    ping.on('close', () => res.json({ output }));
});

module.exports = router;
