import { mergeConfig, defineConfig } from "vitest/config";
import base from "./vite.config.ts";

export default mergeConfig(base, defineConfig({ test: { environment: "jsdom", include: ["src/**/*.test.{ts,tsx}"] } }));
