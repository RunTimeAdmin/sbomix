'use strict';

// Flat config for ESLint 9+. Same rules as the old .eslintrc.json: no shared
// preset, just the rules below. Lints src/ and bin/ via `npm run lint`.

const globals = require('globals');

module.exports = [
    {
        files: ['**/*.js'],
        languageOptions: {
            ecmaVersion: 2022,
            sourceType: 'commonjs',
        },
        rules: {
            // caughtErrors 'none' keeps the ESLint 8 default; v9 changed it to 'all'.
            'no-unused-vars': ['warn', { argsIgnorePattern: '^_', caughtErrors: 'none' }],
            'no-undef':       'error',
            'no-console':     'off',
            'no-var':         'error',
            'prefer-const':   'warn',
            'eqeqeq':         ['error', 'always'],
        },
    },
    {
        files: ['**/*.js'],
        ignores: ['src/api/dashboard.js', 'src/api/js/**'],
        languageOptions: { globals: globals.node },
    },
    {
        // Browser scripts served to the dashboard and the other pages: browser globals, no Node.
        files: ['src/api/dashboard.js', 'src/api/js/**/*.js'],
        languageOptions: { sourceType: 'script', globals: globals.browser },
    },
];
