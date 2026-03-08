import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import dotenv from 'dotenv';
import admin from 'firebase-admin';
import fs from 'fs';

import { createClient } from '@supabase/supabase-js';
import nacl from 'tweetnacl';

dotenv.config();

const app = express();
const PORT = process.env.PORT || 3000;

app.use(helmet());
app.use(cors());
app.use(express.json());

// Supabase Client Initialization
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_ANON_KEY
);

// Firebase Admin Initialization (Standard File-Based Approach)
let serviceAccount = null;

try {
  // Path to the service account key file
  // In production (Render), this path should be set via FIREBASE_CONFIG_PATH
  const configPath = process.env.FIREBASE_CONFIG_PATH || './firebase-service-account.json';
  
  if (fs.existsSync(configPath)) {
    const rawData = fs.readFileSync(configPath, 'utf8').replace(/^\uFEFF/, '');
    serviceAccount = JSON.parse(rawData);
    
    // Ensure private_key has real newlines (fix for common string formatting issues)
    if (serviceAccount.private_key) {
      serviceAccount.private_key = serviceAccount.private_key.replace(/\\n/g, '\n');
    }
    
    admin.initializeApp({
      credential: admin.credential.cert(serviceAccount)
    });
    console.log('✅ Firebase Admin Initialized Successfully from file');
  } else {
    console.warn('⚠️ FCM DISABLED: config file not found. Set FIREBASE_CONFIG_PATH or create firebase-service-account.json');
  }
} catch (e) {
  console.error('❌ Firebase Initialization Error:', e.message);
}

const APP_SECRET = process.env.APP_SECRET || 'dd3_default_secret_2026';

app.get('/', (req, res) => {
  res.status(200).send('DD3 Registry Server is Running');
});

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
 * Sync: Returns ALL registered users (phone_hash + peer info)
 * Client downloads this list and compares against local contacts on-device.
 * No contact hashes are ever uploaded to the server.
 */
app.get('/sync', async (req, res) => {
  const secret = req.query.secret || req.headers['x-app-secret'];
  if (secret !== APP_SECRET) return res.status(403).json({ error: 'Unauthorized' });

  try {
    const { data, error } = await supabase
      .from('dd3_registry')
      .select('phone_hash, peer_id, fcm_token, public_endpoint');

    if (error) throw error;

    // Return compact list: { hash -> { peerId, fcmToken, publicEndpoint } }
    const registry = {};
    data.forEach(entry => {
      registry[entry.phone_hash] = {
        peerId: entry.peer_id,
        fcmToken: entry.fcm_token,
        publicEndpoint: entry.public_endpoint
      };
    });

    console.log(`Sync served: ${data.length} registered users`);
    res.status(200).json({ registry, count: data.length });
  } catch (error) {
    console.error('Supabase Sync Error:', error);
    res.status(500).json({ error: 'Registry sync failed' });
  }
});

/**
 * Stateless FCM Relay
 */
app.post('/relay', async (req, res) => {
  const { secret, targetFcmToken, targetPeerId, payload } = req.body;

  if (secret !== APP_SECRET) {
    return res.status(403).json({ error: 'Unauthorized: Invalid App Secret' });
  }

  if (!payload) {
    return res.status(400).json({ error: 'Missing payload' });
  }

  // 1. Resolve Target Token
  let fcmToken = targetFcmToken;
  if (!fcmToken && targetPeerId) {
    try {
      const { data, error } = await supabase
        .from('dd3_registry')
        .select('fcm_token')
        .eq('peer_id', targetPeerId)
        .single();
      
      if (error || !data) {
        return res.status(404).json({ error: 'Target Peer not found in registry' });
      }
      fcmToken = data.fcm_token;
    } catch (e) {
      return res.status(500).json({ error: 'Lookup failed' });
    }
  }

  if (!fcmToken) {
    return res.status(400).json({ error: 'Missing targetFcmToken or targetPeerId' });
  }

  if (!serviceAccount) {
    return res.status(503).json({ error: 'Firebase not configured on server' });
  }

  try {
    const message = {
      data: {
        ...payload,
        peerId: payload.peerId || payload.fromPeerId || 'unknown'
      },
      token: fcmToken,
      android: {
        priority: 'high'
      }
    };

    await admin.messaging().send(message);
    console.log(`Relay Success -> ${fcmToken.substring(0, 10)}... (Type: ${payload.type})`);
    res.status(200).json({ success: true });
  } catch (error) {
    console.error('Relay Error:', error);
    res.status(500).json({ error: 'Failed to relay notification' });
  }
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`DD3 Stateless Relay running on port ${PORT}`);
});
