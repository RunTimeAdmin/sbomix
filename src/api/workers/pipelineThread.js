'use strict';

/**
 * Runs generateFromDirectory in a worker thread so the scan job's deadline also
 * covers lock file parsing. Parsing is synchronous; an AbortSignal cannot stop
 * it, but terminating the thread can.
 */

const path = require('path');
const { Worker, isMainThread, parentPort, workerData } = require('worker_threads');

/**
 * @param {string} dir
 * @param {object} opts       - generateFromDirectory options (must be cloneable)
 * @param {number} timeoutMs  - hard wall-clock budget; the thread is killed when it runs out
 * @returns {Promise<{ cyclonedx, spdx, stats, aiBom }>}
 */
function runPipelineInThread(dir, opts, timeoutMs) {
    return new Promise((resolve, reject) => {
        if (timeoutMs <= 0) return reject(new Error('Scan timed out before parsing started'));

        const worker = new Worker(__filename, { workerData: { dir, opts } });
        let settled = false;
        const finish = (fn, value) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            fn(value);
        };

        const timer = setTimeout(() => {
            worker.terminate();
            finish(reject, new Error('Scan timed out while parsing'));
        }, timeoutMs);

        worker.once('message', (msg) => {
            worker.terminate();   // don't wait on keep-alive sockets once we have the result
            if (msg.ok) finish(resolve, msg.result);
            else finish(reject, new Error(msg.message));
        });
        worker.once('error', (err) => finish(reject, err));
        worker.once('exit', (code) => finish(reject, new Error(`Scan thread exited with code ${code}`)));
    });
}

if (!isMainThread) {
    const { generateFromDirectory } = require(path.join(__dirname, '..', '..', 'pipeline'));
    generateFromDirectory(workerData.dir, workerData.opts).then(
        (r) => parentPort.postMessage({
            ok: true,
            result: { cyclonedx: r.cyclonedx, spdx: r.spdx, stats: r.stats, aiBom: r.aiBom },
        }),
        (err) => parentPort.postMessage({ ok: false, message: err.message }),
    );
}

module.exports = { runPipelineInThread };
