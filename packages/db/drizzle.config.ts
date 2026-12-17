import { defineConfig } from "drizzle-kit";

const isGenerateCommand = process.argv.includes("generate");
const databaseUrl = process.env.DATABASE_URL;

if (!databaseUrl && !isGenerateCommand) {
  throw new Error(
    "DATABASE_URL is not set. Ensure .env exists at the repository root or set DATABASE_URL in the environment.",
  );
}

export default defineConfig({
  schema: "./src/schema.ts",
  out: "./drizzle",
  dialect: "postgresql",
  dbCredentials: {
    url: databaseUrl ?? "postgresql://wp_audit:CHANGE_ME@localhost:5432/wp_audit",
  },
});
