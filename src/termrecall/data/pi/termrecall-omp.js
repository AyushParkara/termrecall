// SPDX-License-Identifier: GPL-3.0-or-later
import { createConnection } from "node:net";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

function report(path, frame) {
    return new Promise((resolve) => {
        const socket = createConnection({ path });
        let received = "";
        function finish(accepted) {
            clearTimeout(deadline);
            socket.destroy();
            resolve(accepted);
        }
        const deadline = setTimeout(() => finish(false), 500);
        socket.setEncoding("utf8");
        socket.on("connect", () => socket.write(JSON.stringify(frame) + "\n"));
        socket.on("error", () => finish(false));
        socket.on("close", () => finish(false));
        socket.on("data", (chunk) => {
            received += chunk;
            if (received.length > 1024) return finish(false);
            if (!received.includes("\n")) return;
            try {
                const ack = JSON.parse(received);
                finish(ack.ok === true && ack.response === "event" && ack.sequence === frame.command_sequence);
            } catch {
                finish(false);
            }
        });
    });
}

export default function termRecall(omp) {
    let revision = 0;
    let previousReport = Promise.resolve();
    async function capture(_event, ctx) {
        const current = ++revision;
        const shell = process.env.TERMRECALL_SHELL_ID;
        const sequence = Number(process.env.TERMRECALL_ACTIVE_COMMAND);
        const runtime = process.env.XDG_RUNTIME_DIR;
        const path = process.env.TERMRECALL_SOCKET || (runtime && join(runtime, "termrecall/service.sock"));
        if (!shell || !Number.isSafeInteger(sequence) || sequence < 1 || !path) return;
        const file = ctx.sessionManager.getSessionFile();
        const id = ctx.sessionManager.getSessionId();
        const frame = {
            schema_version: 1, operation: "omp_session", shell_id: shell, command_sequence: sequence,
            binding: typeof file === "string" && file.startsWith("/") && file.endsWith(".jsonl") && id
                ? { session_file: file, session_id: id } : null,
        };
        async function send() {
            // The shell bridge may still be delivering its pre-exec event.
            for (const backoff of [0, 40, 120, 300, 600, 1000]) {
                if (backoff) await delay(backoff);
                if (current !== revision || await report(path, frame)) return;
            }
        }
        // Keep reports in lifecycle order even when event handlers overlap.
        // Superseded queued events return without opening another socket.
        previousReport = previousReport.then(send).catch(() => {});
        return previousReport;
    }
    for (const event of ["session_start", "session_switch", "session_branch", "session_clear"]) {
        omp.on(event, capture);
    }
}
