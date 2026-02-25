import { Hono } from "hono";
import { cors } from "hono/cors";
import { streamText } from "hono/streaming";
import { sanitize } from "./sanitize";
import { MOCK_RESPONSE } from "./mock-data";

const app = new Hono();

app.use(
  "/*",
  cors({
    origin: "*",
    exposeHeaders: ["X-Threat-Audit"],
  }),
);

app.get("/stream", (c) => {
  const skipSanitize = c.req.query("raw") === "true";

  const { sanitized, audit } = skipSanitize
    ? { sanitized: MOCK_RESPONSE, audit: [] }
    : sanitize(MOCK_RESPONSE);

  c.header("X-Threat-Audit", JSON.stringify(audit));

  return streamText(c, async (stream) => {
    let cursor = 0;

    while (cursor < sanitized.length) {
      const chunkSize = Math.floor(Math.random() * 4) + 1;
      const chunk = sanitized.slice(cursor, cursor + chunkSize);

      await stream.write(chunk);
      cursor += chunkSize;

      const jitter = Math.floor(Math.random() * 41) + 10;
      await stream.sleep(jitter);
    }
  });
});

app.get("/health", (c) => c.json({ status: "operational" }));

export default {
  port: 3000,
  fetch: app.fetch,
};
