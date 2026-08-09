import { afterAll, afterEach, beforeAll } from "vitest";
import { setupServer } from "msw/node";

/**
 * Shared MSW server for all tests. Every upstream API is mocked here.
 *
 * onUnhandledRequest: "error" is deliberate — any real network call a test
 * accidentally makes fails the run loudly instead of leaking quota or hanging.
 * Intel adapter tests register their handlers on this server via
 * `server.use(...)` and rely on the afterEach reset to stay isolated.
 */
export const server = setupServer();

beforeAll(() => server.listen({ onUnhandledRequest: "error" }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());
