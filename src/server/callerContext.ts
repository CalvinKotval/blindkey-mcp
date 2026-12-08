/**
 * Derived strictly from the trusted transport/auth boundary (env/host binding for stdio;
 * verified OIDC JWT / mTLS cert for Streamable HTTP). NEVER accepted from LLM tool arguments.
 */
export interface CallerContext {
  readonly actor: string;
  readonly agentId: string;
  readonly roles: readonly string[];
  readonly scopes: readonly string[];
  readonly sessionId: string;
}

export interface CallerContextProvider {
  getCallerContext(): Promise<CallerContext> | CallerContext;
}

export class StaticCallerContextProvider implements CallerContextProvider {
  readonly #context: CallerContext;

  constructor(context: CallerContext) {
    this.#context = Object.freeze({
      ...context,
      roles: Object.freeze([...context.roles]),
      scopes: Object.freeze([...context.scopes]),
    });
  }

  getCallerContext(): CallerContext {
    return this.#context;
  }
}
