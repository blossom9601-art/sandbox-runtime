import net from "node:net";

function fail(message, exitCode = 64) {
  process.stderr.write(`${message}\n`);
  process.exitCode = exitCode;
}

function option(name) {
  const index = process.argv.indexOf(name);
  return index === -1 ? null : process.argv[index + 1] ?? null;
}

if (process.argv.includes("--probe")) {
  process.exitCode = 0;
} else {
  const host = String(option("--host") ?? "").trim().toLowerCase();
  const port = Number(option("--port"));
  if (!["127.0.0.1", "::1"].includes(host)) {
    fail("namespace relay target must be loopback");
  } else if (!Number.isSafeInteger(port) || port < 1 || port > 65535) {
    fail("namespace relay target port is invalid");
  } else {
    const socket = net.createConnection({ host, port });
    let connected = false;
    socket.once("connect", () => {
      connected = true;
      process.stdin.pipe(socket);
      socket.pipe(process.stdout);
    });
    process.stdin.once("end", () => socket.end());
    process.stdin.once("error", () => socket.destroy());
    process.stdout.once("error", () => socket.destroy());
    socket.once("error", (error) => {
      fail(`namespace relay connection failed: ${error.code ?? "UNKNOWN"}`, 70);
    });
    socket.once("close", (hadError) => {
      if (!connected || hadError) process.exitCode = 70;
    });
  }
}
