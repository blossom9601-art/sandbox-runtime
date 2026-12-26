import { LocalWasmHttpFunctionProvider, WasmHttpFunctionGateway } from "./http-function-gateway.js";
import { WasmHttpNativeInvoker } from "./http-function-native-invoker.js";
import { WasmHttpFunctionStateMachine } from "./http-function-state-store.js";
import { resolveWasmStateRoot, resolveWasmWorker } from "./worker.js";

export async function createLocalWasmHttpFunctionProvider({
  stateRoot = resolveWasmStateRoot(),
  worker = resolveWasmWorker(),
  clock = Date.now,
  auditSink,
} = {}) {
  const stateMachine = new WasmHttpFunctionStateMachine({ root: stateRoot, clock });
  const invoker = new WasmHttpNativeInvoker({ stateRoot, worker, clock });
  const gateway = new WasmHttpFunctionGateway({
    stateMachine,
    invoker,
    clock,
    ...(auditSink ? { auditSink } : {}),
  });
  await gateway.initialize();
  return Object.freeze({
    stateRoot,
    worker,
    stateMachine,
    invoker,
    gateway,
    provider: new LocalWasmHttpFunctionProvider({ gateway, stateMachine }),
  });
}
