'use strict';

const { rateLimit } = require('express-rate-limit');

// shortcut: counts live in this process's memory, so a restart resets them and two
// API instances would each allow the full amount; move to a shared store (Redis or
// Postgres) before running more than one API instance.

const apiLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 120,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many requests' },
});

const ingestLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 30,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Ingest rate limit exceeded' },
});

const registerLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    max: 5,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many registration attempts — try again in an hour' },
});

const resendKeyLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    max: 3,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many requests — try again in an hour' },
});

const scanLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    max: 30,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Scan rate limit exceeded — try again in an hour' },
});


const loginLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    max: 5,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many login attempts — try again in an hour' },
});

const authLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    max: 10,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many auth attempts — try again in an hour' },
});

// Sign-up links and the GitHub callback are pages outside /api/, so apiLimiter
// does not cover them.
const pageLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    max: 30,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many attempts. Try again in an hour.' },
});

// AI explain calls a paid model. Counted per org, so one org on many IPs still has
// one budget. Runs after requireScope, which sets req.org.
const explainLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    max: 10,
    keyGenerator: (req) => req.org.id,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'AI explain limit reached (10 an hour). Try again later.' },
});

module.exports = { apiLimiter, ingestLimiter, registerLimiter, resendKeyLimiter, scanLimiter, loginLimiter, authLimiter, pageLimiter, explainLimiter };
