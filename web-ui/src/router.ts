/**
 * Simple hash-based router.
 *
 * Routes are resolved from `window.location.hash`.  Each route maps to a
 * callback that receives the matched path and any captured params.
 */

export interface Route {
  pattern: string;
  handler: RouteHandler;
}

export type RouteHandler = (params: Record<string, string>) => void;

export class Router {
  private static routes: Route[] = [];
  private static currentHandler?: RouteHandler;

  /** Register a route.  Patterns may contain `:param` segments. */
  static register(pattern: string, handler: RouteHandler): void {
    Router.routes.push({ pattern, handler });
  }

  /** Start listening to hash changes. */
  static init(): void {
    window.addEventListener('hashchange', () => Router.resolve());
    Router.resolve();
  }

  /** Resolve the current hash against registered routes. */
  static resolve(): void {
    const hash = window.location.hash.replace(/^#/, '') || '/';
    const segments = hash.split('/').filter(Boolean);

    for (const route of Router.routes) {
      const routeSegments = route.pattern.split('/').filter(Boolean);
      if (routeSegments.length !== segments.length) continue;

      const params: Record<string, string> = {};
      let match = true;

      for (let i = 0; i < routeSegments.length; i++) {
        if (routeSegments[i].startsWith(':')) {
          params[routeSegments[i].slice(1)] = segments[i];
        } else if (routeSegments[i] !== segments[i]) {
          match = false;
          break;
        }
      }

      if (match) {
        Router.currentHandler = route.handler;
        route.handler(params);
        return;
      }
    }

    console.warn(`[router] no route matched hash: "${hash}"`);
  }
}
