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
        const deadline = setTimeout(() => finish(false), 150);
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

export default function termRecall(pi) {
    pi.on("session_start", async (_event, ctx) => {
        const shell = process.env.TERMRECALL_SHELL_ID;
        const sequence = Number(process.env.TERMRECALL_ACTIVE_COMMAND);
        const runtime = process.env.XDG_RUNTIME_DIR;
        const path = process.env.TERMRECALL_SOCKET || (runtime && join(runtime, "termrecall/service.sock"));
        if (!shell || !Number.isSafeInteger(sequence) || sequence < 1 || !path) return;
        const file = ctx.sessionManager.getSessionFile();
        const id = ctx.sessionManager.getSessionId();
        const frame = {
            schema_version: 1, operation: "pi_session", shell_id: shell, command_sequence: sequence,
            binding: file && id ? { session_file: file, session_id: id } : null,
        };
        // The Bash bridge can still be delivering its pre-exec event at startup.
        for (const backoff of [0, 40, 120]) {
            if (backoff) await delay(backoff);
            if (await report(path, frame)) return;
        }
    });
}
