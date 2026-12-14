'use strict';

const express = require('express');
const cors    = require('cors');
const helmet  = require('helmet');
const { apiLimiter } = require('./middleware/rateLimits');

const app = express();

app.set('trust proxy', 1);

app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc:  ["'self'"],
            scriptSrc:   ["'self'", "'unsafe-inline'"],
            styleSrc:    ["'self'", "'unsafe-inline'"],
            connectSrc:  ["'self'"],
            imgSrc:      ["'self'", 'data:'],
            fontSrc:     ["'self'"],
            objectSrc:   ["'none'"],
            frameSrc:    ["'none'"],
        },
    },
}));
app.disable('x-powered-by');

if (process.env.CORS_ORIGIN) {
    app.use(cors({
        origin: process.env.CORS_ORIGIN,
        methods: ['GET', 'POST', 'DELETE', 'PATCH'],
        allowedHeaders: ['Authorization', 'Content-Type'],
        credentials: true,
    }));
}

// Stripe webhook must come before express.json() — needs raw body
app.use(require('./routes/webhooks'));

app.use(express.json({ limit: '10mb' }));
// Express 5 leaves req.body undefined when no JSON body was sent. Default it so
// handlers that destructure it reach their own 400 instead of throwing.
app.use((req, _res, next) => { if (req.body === undefined) req.body = {}; next(); });

app.use('/api/', apiLimiter);

// Routes
app.use(require('./routes/staticPages'));
app.use(require('./routes/registration'));
app.use(require('./routes/apps'));
app.use(require('./routes/ingest'));
app.use(require('./routes/scans'));
app.use(require('./routes/vex'));
app.use(require('./routes/keys'));
app.use(require('./routes/session'));
app.use(require('./routes/githubAuth'));
app.use(require('./routes/billing'));
app.use(require('./routes/admin'));

// Last-resort error handler. Express's default one sends err.stack to the
// client unless NODE_ENV=production; this one never echoes the error.
app.use((err, req, res, _next) => {
    const status = Number.isInteger(err.status) && err.status >= 400 && err.status < 500 ? err.status : 500;
    if (status === 500) console.error('[app]', req.method, req.path, err.message);
    if (res.headersSent) return;
    res.status(status).json({
        error: status === 413 ? 'Request body too large' : status === 500 ? 'Internal server error' : 'Bad request',
    });
});

module.exports = app;
