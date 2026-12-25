import { defineConfig } from "tsup";

const common = { entry: ["src/index.ts"], outDir: "dist" };

export default defineConfig([
  { ...common, format: "esm", dts: true, clean: true },
  // jose 6 is ESM-only, and Node before 20.19 cannot require() ESM, so the
  // CommonJS build carries its own copy.
  { ...common, format: "cjs", dts: true, noExternal: ["jose"] },
]);
