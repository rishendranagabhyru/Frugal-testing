/**
 * Q2: Cryptographic Replay Testing - Mock Express Server
 * Implements HMAC-SHA512 validation and replay detection
 */

const express = require('express');
const crypto = require('crypto');
const app = express();
const PORT = 3001;

app.use(express.json());
app.use(express.text());

// Store to track replay attempts
const requestHistory = new Map();
const transactions = new Map();

/**
 * POST /api/v1/transaction
 * Generate initial transaction with nonce and timestamp
 */
app.post('/api/v1/transaction', (req, res) => {
    console.log('[POST] /api/v1/transaction');
    
    const transactionId = `txn_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`;
    const nonce = crypto.randomBytes(16).toString('hex');
    const timestamp = Math.floor(Date.now() / 1000);
    
    transactions.set(transactionId, {
        id: transactionId,
        nonce: nonce,
        timestamp: timestamp,
        status: 'created'
    });
    
    console.log(`✓ Transaction created: ${transactionId}`);
    console.log(`✓ Nonce: ${nonce}`);
    console.log(`✓ Timestamp: ${timestamp}`);
    
    res.status(201).json({
        transaction_id: transactionId,
        nonce: nonce,
        timestamp: timestamp,
        message: 'Transaction created. Use nonce for HMAC validation.'
    });
});

/**
 * PUT /api/v1/transaction/:id
 * Update transaction with HMAC-SHA512 validation
 */
app.put('/api/v1/transaction/:id', (req, res) => {
    const transactionId = req.params.id;
    const xFrugalMac = req.headers['x-frugal-mac'];
    const xTimestamp = req.headers['x-timestamp'];
    const xSalt = req.headers['x-salt'];
    const bodyData = typeof req.body === 'string' ? req.body : JSON.stringify(req.body);
    
    console.log(`\n[PUT] /api/v1/transaction/${transactionId}`);
    console.log(`X-Frugal-Mac: ${xFrugalMac.substring(0, 32)}...`);
    console.log(`Timestamp: ${xTimestamp}`);
    console.log(`Salt: ${xSalt}`);
    
    // Validate transaction exists
    if (!transactions.has(transactionId)) {
        console.log(`✗ Transaction not found: ${transactionId}`);
        return res.status(404).json({ error: 'Transaction not found' });
    }
    
    // Validate HMAC
    const secret = "test-secret-key";
    const message = `${bodyData}:${xTimestamp}:${xSalt}`;
    
    const expectedMac = crypto
        .createHmac('sha512', secret)
        .update(message)
        .digest('hex');
    
    console.log(`Expected MAC: ${expectedMac.substring(0, 32)}...`);
    console.log(`Received MAC: ${xFrugalMac ? xFrugalMac.substring(0, 32) + '...' : 'missing'}`);
    
    if (expectedMac !== xFrugalMac) {
        console.log(`✗ HMAC validation failed`);
        return res.status(401).json({ error: 'HMAC validation failed' });
    }
    
    console.log(`✓ HMAC validation passed`);
    
    // Validate timestamp freshness (±5 seconds)
    const currentTime = Math.floor(Date.now() / 1000);
    const timestampDiff = Math.abs(currentTime - parseInt(xTimestamp));
    
    console.log(`Timestamp difference: ${timestampDiff}s`);
    
    if (timestampDiff > 5) {
        console.log(`✗ Timestamp too old`);
        return res.status(401).json({ error: 'Timestamp expired' });
    }
    
    console.log(`✓ Timestamp valid`);
    
    // Check for replay attack (duplicate request within 150ms)
    const requestKey = `${transactionId}:${xFrugalMac}:${xTimestamp}:${xSalt}`;
    const lastRequestTime = requestHistory.get(requestKey);
    const currentRequestTime = Date.now();
    
    if (lastRequestTime) {
        const timeSinceLastRequest = currentRequestTime - lastRequestTime;
        console.log(`⚠ Duplicate request detected (${timeSinceLastRequest}ms since last)`);
        
        if (timeSinceLastRequest < 150) {
            console.log(`✗ REPLAY ATTACK DETECTED - Request rejected`);
            return res.status(409).json({ 
                error: 'Conflict',
                message: 'Duplicate transaction detected - replay attack',
                code: 'REPLAY_DETECTED'
            });
        }
    }
    
    // Record this request
    requestHistory.set(requestKey, currentRequestTime);
    
    // Update transaction
    const transaction = transactions.get(transactionId);
    transaction.status = 'completed';
    transaction.updatedAt = new Date().toISOString();
    
    console.log(`✓ Transaction updated successfully`);
    
    res.status(200).json({
        transaction_id: transactionId,
        status: 'completed',
        message: 'Transaction processed successfully',
        timestamp: new Date().toISOString()
    });
});

// Health check
app.get('/health', (req, res) => {
    res.status(200).json({ status: 'ok', server: 'Q2 Mock Replay Test Server' });
});

// Start server
app.listen(PORT, () => {
    console.log("=".repeat(80));
    console.log(`Q2 Mock Server started on http://localhost:${PORT}`);
    console.log("=".repeat(80));
    console.log('Endpoints:');
    console.log(`  POST   /api/v1/transaction`);
    console.log(`  PUT    /api/v1/transaction/:id`);
    console.log(`  GET    /health`);
    console.log('=' .repeat(80));
});

// Graceful shutdown
process.on('SIGINT', () => {
    console.log('\nShutting down server...');
    process.exit(0);
});