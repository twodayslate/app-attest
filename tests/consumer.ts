// Compile through the public exports with standard TypeScript import rules.
import worker from "@twodayslate/app-attest/worker";
import type { Env } from "@twodayslate/app-attest/types";

export function handle(request: Request, env: Env): Promise<Response> {
  return worker.fetch(request, env);
}
