export {};

declare global {
  interface SqlStorageCursor<T = Record<string, unknown>> {
    toArray(): T[];
    rowsWritten: number;
  }
  interface DurableObjectStorage {
    sql: { exec<T = Record<string, unknown>>(query: string, ...bindings: unknown[]): SqlStorageCursor<T> };
    setAlarm(scheduledTime: number | Date): Promise<void>;
    deleteAlarm(): Promise<void>;
  }
  interface DurableObjectState {
    storage: DurableObjectStorage;
    blockConcurrencyWhile<T>(callback: () => Promise<T>): Promise<T>;
    acceptWebSocket(socket: WebSocket): void;
    getWebSockets(): WebSocket[];
  }
  interface DurableObject {
    fetch(request: Request): Promise<Response>;
    alarm?(): Promise<void>;
  }
  interface DurableObjectId {}
  interface DurableObjectStub {
    fetch(request: Request | string, init?: RequestInit): Promise<Response>;
  }
  interface DurableObjectNamespace {
    idFromName(name: string): DurableObjectId;
    get(id: DurableObjectId): DurableObjectStub;
  }
  interface WebSocket {
    serializeAttachment(value: unknown): void;
    deserializeAttachment(): unknown;
  }
  interface ResponseInit {
    webSocket?: WebSocket;
  }
  class WebSocketPair {
    0: WebSocket;
    1: WebSocket;
    [index: number]: WebSocket;
  }
}
