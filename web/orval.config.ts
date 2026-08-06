import { defineConfig } from "orval";

// Generates a typed TanStack-Query client from the backend OpenAPI.
// Refresh with `npm run gen` after adding/changing a backend endpoint.
// Produces src/api/<tag>/*.ts (hooks) + src/api/model/*.ts (types).
export default defineConfig({
  rvmc: {
    input: "./openapi.json",
    output: {
      mode: "tags-split",
      target: "src/api",
      schemas: "src/api/model",
      client: "react-query",
      clean: true,
      prettier: false,
      override: {
        mutator: { path: "./src/lib/axios.ts", name: "customInstance" },
        query: { useQuery: true, useMutation: true },
      },
    },
  },
});
