// The worker bundle's entry (bundled as pages/engine.host.mjs). The worker shell
// pages/engine.worker.mjs is:   import { start } from "./engine.host.mjs"; start(self);
// The page imports the same bundle when no worker can start and uses EngineHost directly.
export { serve as start, EngineHost, METHODS } from "./host.js";
