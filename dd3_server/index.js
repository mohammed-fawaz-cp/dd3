import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import dotenv from 'dotenv';
import admin from 'firebase-admin';

import { createClient } from '@supabase/supabase-js';
import nacl from 'tweetnacl';

dotenv.config();

const app = express();
const PORT = process.env.PORT || 3000;

// Supabase Client Initialization
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_ANON_KEY
);

// Firebase Admin Initialization (Production-Grade Robust Parsing)
let serviceAccount = null;
const saRaw = process.env.FIREBASE_SERVICE_ACCOUNT;

if (saRaw) {
  try {
    let cleanSa = saRaw.trim();
    
    // Remove wrapping quotes if present
    if ((cleanSa.startsWith("'") && cleanSa.endsWith("'")) || 
        (cleanSa.startsWith('"') && cleanSa.endsWith('"'))) {
      cleanSa = cleanSa.slice(1, -1);
    }

    // Try parsing as Base64 first (Recommended for Render to avoid newline issues)
    if (!cleanSa.startsWith('{')) {
      try {
        const decoded = Buffer.from(cleanSa, 'base64').toString('utf-8');
        if (decoded.startsWith('{')) {
          serviceAccount = JSON.parse(decoded);
          console.log('✅ Firebase: Loaded via Base64');
        }
      } catch (e) { /* Not base64, continue to JSON */ }
    }

    // Fallback: Parse as raw JSON
    if (!serviceAccount) {
      serviceAccount = JSON.parse(cleanSa);
      console.log('✅ Firebase: Loaded via Raw JSON');
    }

    // CRITICAL: Firebase private_key MUST have actual newlines, not the string "\\n"
    if (serviceAccount && serviceAccount.private_key) {
      serviceAccount.private_key = serviceAccount.private_key.replace(/\\n/g, '\n');
    }
  } catch (e) {
    console.error('❌ Firebase Config Error:', e.message);
  }
}

if (serviceAccount && serviceAccount.private_key) {
  admin.initializeApp({
    credential: admin.credential.cert(serviceAccount)
  });
  console.log('✅ Firebase Admin Initialized Successfully');
} else {
  console.error('⚠️ FCM DISABLED: FIREBASE_SERVICE_ACCOUNT is missing or invalid.');
}

const APP_SECRET = process.env.APP_SECRET || 'dd3_default_secret_2026';

app.get('/health', (req, res) => {
  res.status(200).json({ status: 'UP', message: 'Stateless Registry Operating' });
});

/**
 * Register Peer Identity
 * phoneHash: SHA256 of phone number
 * data: { peerId, fcmToken, publicEndpoint, timestamp, signature }
 * signature: nacl signature of (phoneHash + timestamp) using peerId secret key
 */
app.post('/register', async (req, res) => {
  const { secret, phoneHash, peerId, fcmToken, publicEndpoint, timestamp, signature } = req.body;

  // 1. Basic Security Validation
  if (secret !== APP_SECRET) return res.status(403).json({ error: 'Unauthorized' });
  if (!phoneHash || !peerId || !fcmToken) return res.status(400).json({ error: 'Missing fields' });

  // 2. Cryptographic Verification (Production Hardening)
  if (signature && timestamp) {
    try {
      // peerId (Base64Url) is the Public Key
      const publicKey = Buffer.from(peerId.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
      const sigBytes = Buffer.from(signature, 'base64');
      const msgBytes = Buffer.from(phoneHash + timestamp);

      const isValid = nacl.sign.detached.verify(msgBytes, sigBytes, publicKey);
      if (!isValid) {
        return res.status(401).json({ error: 'Invalid signature. Identity verification failed.' });
      }

      // Check timestamp freshness (optional, 5 min window)
      const now = Math.floor(Date.now() / 1000);
      if (Math.abs(now - timestamp) > 300) {
        return res.status(401).json({ error: 'Registration timestamp expired.' });
      }
    } catch (e) {
      console.error('Signature verification error:', e);
      return res.status(400).json({ error: 'Signature verification failed.' });
    }
  }

  // 3. Persistent Storage (Supabase)
  try {
    const { error } = await supabase
      .from('dd3_registry')
      .upsert({
        phone_hash: phoneHash,
        peer_id: peerId,
        fcm_token: fcmToken,
        public_endpoint: publicEndpoint,
        last_registered_at: new Date().toISOString()
      }, { onConflict: 'phone_hash' });

    if (error) throw error;

    console.log(`Registered & Persisted: ${phoneHash.substring(0, 10)}...`);
    res.status(200).json({ success: true });
  } catch (error) {
    console.error('Supabase Registry Error:', error);
    res.status(500).json({ error: 'Identity persistence failed' });
  }
});

/**
 * Bulk Lookup Contact Hashes
 */
app.post('/lookup', async (req, res) => {
  const { secret, hashes } = req.body;

  if (secret !== APP_SECRET) return res.status(403).json({ error: 'Unauthorized' });
  if (!Array.isArray(hashes)) return res.status(400).json({ error: 'hashes must be an array' });

  try {
    const { data, error } = await supabase
      .from('dd3_registry')
      .select('phone_hash, peer_id, fcm_token, public_endpoint')
      .in('phone_hash', hashes);

    if (error) throw error;

    const found = {};
    data.forEach(entry => {
      found[entry.phone_hash] = {
        peerId: entry.peer_id,
        fcmToken: entry.fcm_token,
        publicEndpoint: entry.public_endpoint
      };
    });

    res.status(200).json({ found });
  } catch (error) {
    console.error('Supabase Lookup Error:', error);
    res.status(500).json({ error: 'Registry lookup failed' });
  }
});

/**
 * Stateless FCM Relay
 */
app.post('/relay', async (req, res) => {
  const { secret, targetFcmToken, payload } = req.body;

  if (secret !== APP_SECRET) {
    return res.status(403).json({ error: 'Unauthorized: Invalid App Secret' });
  }

  if (!targetFcmToken || !payload) {
    return res.status(400).json({ error: 'Missing targetFcmToken or payload' });
  }

  if (!serviceAccount) {
    return res.status(503).json({ error: 'Firebase not configured on server' });
  }

  try {
    const message = {
      data: {
        ...payload,
        type: payload.type || 'HANDSHAKE_WAKEUP',
        peerId: payload.fromPeerId || 'unknown'
      },
      token: targetFcmToken,
      android: {
        priority: 'high'
      }
    };

    await admin.messaging().send(message);
    console.log(`FCM Relay Success -> ${targetFcmToken.substring(0, 10)}...`);
    res.status(200).json({ success: true });
  } catch (error) {
    console.error('FCM Relay Error:', error);
    res.status(500).json({ error: 'Failed to relay notification' });
  }
});

app.listen(PORT, () => {
  console.log(`DD3 Stateless Relay running on port ${PORT}`);
});
