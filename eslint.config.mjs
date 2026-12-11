import js from "@eslint/js";
import nextVitals from "eslint-config-next/core-web-vitals";
import prettierConfig from "eslint-config-prettier";
import tseslint from "typescript-eslint";

export default tseslint.config(
  {
    ignores: [
      "**/node_modules/**",
      "**/.next/**",
      "**/dist/**",
      "**/build/**",
      "**/out/**",
      "apps/web/next-env.d.ts",
    ],
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  ...nextVitals.map((config) => ({
    ...config,
    files: config.files ?? ["apps/web/**/*.{js,jsx,ts,tsx}"],
  })),
  {
    rules: {
      "@next/next/no-html-link-for-pages": "off",
    },
  },
  prettierConfig,
);
