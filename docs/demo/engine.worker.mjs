// exchangeprint worker shell: runs the engine (engine.host.mjs) off the page thread.
import { start } from "./engine.host.mjs";
start(self);
