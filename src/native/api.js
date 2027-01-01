import { SandboxError } from "../errors.js";
import {
  assertOperationContext,
  nativeContractVersions,
} from "./contracts.js";

export const nativeRuntimeOperations = Object.freeze([
  "probe",
  "getVersion",
  "pullImage",
  "verifyImage",
  "inspectImage",
  "listImages",
  "removeImage",
  "importImage",
  "exportImage",
  "prepareRootfs",
  "createSnapshot",
  "inspectSnapshot",
  "deleteSnapshot",
  "compileSpec",
  "removeBundle",
  "createContainer",
  "launchBatch",
  "startContainer",
  "stopContainer",
  "restartContainer",
  "killContainer",
  "deleteContainer",
  "inspectContainer",
  "listContainers",
  "exec",
  "openTerminal",
  "writeTerminal",
  "readTerminal",
  "resizeTerminal",
  "closeTerminal",
  "logs",
  "stats",
  "createNetwork",
  "deleteNetwork",
  "createVolume",
  "deleteVolume",
  "watchEvents",
  "reconcile",
  "healthCheck",
]);

export class NativeRuntimeUnavailableError extends SandboxError {
  constructor(operation) {
    super(`Native runtime operation "${operation}" is not implemented.`, {
      code: "NATIVE_RUNTIME_NOT_IMPLEMENTED",
      exitCode: 3,
      details: { operation },
    });
    this.name = "NativeRuntimeUnavailableError";
  }
}

export class NativeRuntimeTemporarilyUnavailableError extends SandboxError {
  constructor(operation) {
    super(`Native runtime operation "${operation}" is temporarily unavailable.`, {
      code: "NATIVE_RUNTIME_TEMPORARILY_UNAVAILABLE",
      exitCode: 3,
      details: { operation },
    });
    this.name = "NativeRuntimeTemporarilyUnavailableError";
  }
}

export class NativeRuntimeApi {
  #implementation;

  constructor({ implementation = null } = {}) {
    this.#implementation = implementation;
  }

  #isImplemented(operation) {
    if (typeof this.#implementation?.[operation] !== "function") return false;
    const availability = this.#implementation?.isOperationAvailable;
    return typeof availability !== "function" ||
      availability.call(this.#implementation, operation) !== false;
  }

  describe() {
    const implementedOperations = nativeRuntimeOperations.filter(
      (operation) => this.#isImplemented(operation),
    );
    return Object.freeze({
      schema: nativeContractVersions.api,
      version: "1.0.1",
      operations: nativeRuntimeOperations,
      implementedOperations: Object.freeze(implementedOperations),
      implemented: implementedOperations.length > 0,
    });
  }

  async invoke(operation, request = {}) {
    if (!nativeRuntimeOperations.includes(operation)) {
      throw new SandboxError(`Unknown native runtime operation "${operation}".`, {
        code: "NATIVE_OPERATION_UNKNOWN",
        exitCode: 2,
        details: { operation },
      });
    }
    assertOperationContext(request.context);
    const handler = this.#implementation?.[operation];
    if (typeof handler !== "function") {
      throw new NativeRuntimeUnavailableError(operation);
    }
    if (!this.#isImplemented(operation)) {
      throw new NativeRuntimeTemporarilyUnavailableError(operation);
    }
    return await handler.call(this.#implementation, request);
  }

  async probe(request) { return await this.invoke("probe", request); }
  async getVersion(request) { return await this.invoke("getVersion", request); }
  async pullImage(request) { return await this.invoke("pullImage", request); }
  async verifyImage(request) { return await this.invoke("verifyImage", request); }
  async inspectImage(request) { return await this.invoke("inspectImage", request); }
  async listImages(request) { return await this.invoke("listImages", request); }
  async removeImage(request) { return await this.invoke("removeImage", request); }
  async importImage(request) { return await this.invoke("importImage", request); }
  async exportImage(request) { return await this.invoke("exportImage", request); }
  async prepareRootfs(request) { return await this.invoke("prepareRootfs", request); }
  async createSnapshot(request) { return await this.invoke("createSnapshot", request); }
  async inspectSnapshot(request) { return await this.invoke("inspectSnapshot", request); }
  async deleteSnapshot(request) { return await this.invoke("deleteSnapshot", request); }
  async compileSpec(request) { return await this.invoke("compileSpec", request); }
  async removeBundle(request) { return await this.invoke("removeBundle", request); }
  async createContainer(request) { return await this.invoke("createContainer", request); }
  async launchBatch(request) { return await this.invoke("launchBatch", request); }
  async startContainer(request) { return await this.invoke("startContainer", request); }
  async stopContainer(request) { return await this.invoke("stopContainer", request); }
  async restartContainer(request) { return await this.invoke("restartContainer", request); }
  async killContainer(request) { return await this.invoke("killContainer", request); }
  async deleteContainer(request) { return await this.invoke("deleteContainer", request); }
  async inspectContainer(request) { return await this.invoke("inspectContainer", request); }
  async listContainers(request) { return await this.invoke("listContainers", request); }
  async exec(request) { return await this.invoke("exec", request); }
  async openTerminal(request) { return await this.invoke("openTerminal", request); }
  async writeTerminal(request) { return await this.invoke("writeTerminal", request); }
  async readTerminal(request) { return await this.invoke("readTerminal", request); }
  async resizeTerminal(request) { return await this.invoke("resizeTerminal", request); }
  async closeTerminal(request) { return await this.invoke("closeTerminal", request); }
  async logs(request) { return await this.invoke("logs", request); }
  async stats(request) { return await this.invoke("stats", request); }
  async createNetwork(request) { return await this.invoke("createNetwork", request); }
  async deleteNetwork(request) { return await this.invoke("deleteNetwork", request); }
  async createVolume(request) { return await this.invoke("createVolume", request); }
  async deleteVolume(request) { return await this.invoke("deleteVolume", request); }
  async watchEvents(request) { return await this.invoke("watchEvents", request); }
  async reconcile(request) { return await this.invoke("reconcile", request); }
  async healthCheck(request) { return await this.invoke("healthCheck", request); }
}
