// Exercise both public exports from a strict NodeNext consumer.
import worker from "@twodayslate/app-attest/worker";
import type { Env } from "@twodayslate/app-attest/types";

export function handle(request: Request, env: Env): Promise<Response> {
  return worker.fetch(request, env);
}
