@platform @web-interface @web-acceptance @adr-0006 @adr-0007 @uc-platform-web-interface
Feature: Magrathea PKI web interface

  Business Need:
  As a PKI administrator
  I want one shared web interface that is served by server-web or embedded by client-gui and desktop-gui
  So that key, profile, and policy administration behaves consistently across every delivery variant

  Rules:
  - The web interface is a single-page application shared by all delivery variants
  - The stack is React 19 + TypeScript + Vite + Vitest + react-router-dom, adopted from the magrathea/git frontend
  - Every page is reached through HAL/HATEOAS `_links` from the API root; the SPA never hard-codes resource paths
  - Every page renders truthful states: loading, empty, error, offline, and truncated — never silently blank
  - Keyboard navigation, ARIA labels, visible focus, and skip links are required on every page
  - API access authenticates through bearer credential exchange against the remote server-api (client-gui) or the local-api (desktop-gui)
  - Layouts are responsive at 360, 768, and 1440 CSS-pixel widths
  - Key lifecycle screens: list, generate (with policy eligibility), detail, and sign content (audited)
  - Profile screens: list and admit; Policy screen: evaluate
  - Deployment modes: server-web serves the SPA; client-gui uses the remote API; desktop-gui uses the local API

  @functional-requirement @non-functional-requirement @web-acceptance @implemented-and-validated @req-platform-web-interface-001
  Scenario: Adopt the React 19 single-page stack for the web interface
    Given the web interface is built as a single-page application
    And the shared frontend stack is adopted from the magrathea/git frontend
    When the web-ui build manifest is inspected
    Then the SPA is authored in TypeScript
    And the SPA uses React 19 with react-dom
    And the SPA is built and served by Vite
    And the SPA is tested with Vitest and React Testing Library
    And routing is managed by react-router-dom
    And the SPA compiles to static assets that server-web can serve

  @functional-requirement @web-acceptance @implemented-and-validated @req-platform-web-interface-002
  Scenario: Serve the SPA from server-web
    Given server-web is the delivery variant for the web interface
    And the shared web UI is already served by server-web
    When an administrator opens the web interface route on server-web
    Then server-web serves the SPA and its static assets
    And the browser loads the SPA without a server-rendered fallback
    And the SPA resolves its API base to the server-web API

  @functional-requirement @web-acceptance @implemented-and-validated @req-platform-web-interface-003
  Scenario: Resolve the remote API base from client-gui
    Given client-gui embeds the shared web interface
    And client-gui already calls the remote server-api
    When the SPA starts inside client-gui
    Then the SPA resolves its API base to the configured remote server-api endpoint
    And the SPA never falls back to a local API in this variant

  @functional-requirement @web-acceptance @implemented-and-validated @req-platform-web-interface-004
  Scenario: Resolve the local API base from desktop-gui
    Given desktop-gui embeds the shared web interface
    And desktop-gui already runs with a local API
    When the SPA starts inside desktop-gui
    Then the SPA resolves its API base to the local-api endpoint
    And the SPA never substitutes a remote server-api endpoint in this variant

  @functional-requirement @web-acceptance @partial @req-platform-web-interface-005
  Scenario: Derive the route map from HAL `_links` in the API root
    Given the web interface is loaded for a PKI administrator
    When the SPA fetches the API root
    And the root response exposes `_links` with relations "dashboard", "keys", "generate", "sign", "profiles", "admit", "policies", and "evaluate"
    Then the SPA derives its route map from those `_links`
    And the dashboard, keys, profiles, and policies routes resolve to the relation targets
    And no route or resource path is hard-coded in the SPA
    And a missing `_links` relation removes the corresponding route from navigation

  @functional-requirement @web-acceptance @partial @req-platform-web-interface-006
  Scenario: Render the dashboard from the API root
    Given the API root exposes a "dashboard" link relation
    And the SPA has loaded the dashboard route
    When the dashboard page is inspected
    Then it shows the PKI overview from the dashboard relation target
    And it links to the keys, profiles, and policies pages
    And the active navigation item is marked as current
    And the page heading is reachable by keyboard focus after navigation

  @functional-requirement @non-functional-requirement @web-acceptance @partial @req-platform-web-interface-007
  Scenario: Show a truthful loading state on every page
    Given the SPA is fetching data for a page
    When the page is rendered before the response completes
    Then the page shows a visible loading indicator with role "status"
    And the loading indicator announces "Loading …" to assistive technology
    And the page is never blank while data is pending
    And interactive controls remain disabled until the data arrives

  @functional-requirement @non-functional-requirement @web-acceptance @partial @req-platform-web-interface-008
  Scenario: Show a truthful empty state on every page
    Given the API returns an empty collection for the current page
    When the page is rendered
    Then the page shows an empty-state message with role "status"
    And the empty state names the resource, for example "No keys found"
    And the empty state offers the primary action, for example "Generate a key"
    And the page is never blank when a collection is empty

  @functional-requirement @non-functional-requirement @web-acceptance @partial @req-platform-web-interface-009
  Scenario: Show a truthful error state on every page
    Given the API returns a failure for the current page
    When the page is rendered
    Then the page shows the error message returned by the API
    And the page offers a retry control that repeats the failed request
    And the error state announces the failure with role "status"
    And the page is never blank after an API failure

  @functional-requirement @non-functional-requirement @web-acceptance @absent @req-platform-web-interface-010
  Scenario: Show a truthful offline state distinct from server errors
    Given the API base is unreachable for the current delivery variant
    When the SPA cannot reach the API
    Then the page shows an offline state that names the unavailable API base
    And the offline state is distinct from an API error response
    And cached `_links` from the last successful root fetch still drive navigation
    And the page is never blank while offline

  @functional-requirement @non-functional-requirement @web-acceptance @absent @req-platform-web-interface-011
  Scenario: Show a truthful truncated state for long collections
    Given the API collection response carries a truncated indicator and a "next" link relation
    When the page renders the collection
    Then the page states how many items are shown of the total, for example "Showing first 50 of 120 keys"
    And the page offers a load-more control that follows the "next" relation
    And the truncated indicator announces the partial result with role "status"
    And the page is never blank when a collection is truncated

  @functional-requirement @non-functional-requirement @web-acceptance @absent @req-platform-web-interface-012
  Scenario: Pass an axe accessibility scan on every route
    Given the web interface is served to a PKI administrator
    When axe-core scans each route with the WCAG 2.1 AA ruleset after render and after every state transition
    Then no serious or critical accessibility violation is reported on any route

  @functional-requirement @non-functional-requirement @web-acceptance @partial @req-platform-web-interface-013
  Scenario: Support keyboard-only navigation on every page
    Given a keyboard-only PKI administrator is using the web interface
    When every page is exercised with Tab, Shift+Tab, Enter, and Space
    Then all interactive controls are reachable and operable without a pointer
    And the Tab order follows the visual order
    And no focus trap prevents leaving any control
    And focus returns to the page heading after a route change

  @functional-requirement @non-functional-requirement @web-acceptance @partial @req-platform-web-interface-014
  Scenario: Provide ARIA labels, visible focus, and a skip link on every page
    Given the web interface is rendered
    When the page semantics are inspected
    Then the primary navigation has role "navigation" with an aria-label
    And the active navigation item carries aria-current="page"
    And icon-only controls carry an aria-label
    And interactive controls show a visible focus outline with the :focus-visible selector
    And a skip link to the main content is the first focusable element on the page

  @functional-requirement @non-functional-requirement @web-acceptance @absent @req-platform-web-interface-015
  Scenario: Authenticate every API request with a bearer credential exchange
    Given the delivery variant is client-gui against the remote server-api or desktop-gui against the local-api
    When the SPA performs an API request
    Then the request carries the bearer access token in the Authorization header
    And the access token is obtained by a bearer credential exchange for the current variant
    And on a 401 response the SPA re-exchanges the credentials and retries the request once
    And a failed credential exchange surfaces the authentication error state

  @functional-requirement @non-functional-requirement @web-acceptance @partial @req-platform-web-interface-016
  Scenario Outline: Layout is responsive at common PKI administrator widths
    Given the web interface is rendered at <width> CSS pixels
    And the current route is the keys list
    When the layout is inspected
    Then key list rows remain usable at that width
    And primary actions are reachable without horizontal scrolling
    And interactive controls remain at least 44 CSS-pixel tap targets
    And navigation remains reachable

    Examples:
      | width |
      | 360   |
      | 768   |
      | 1440  |

  @functional-requirement @web-acceptance @partial @req-platform-web-interface-017
  Scenario: List keys from the keys collection
    Given the API root exposes a "keys" link relation
    And the SPA has loaded the keys list route
    When the keys list page is rendered
    Then it shows key rows with handle, algorithm, state, and creation time
    And each row links to the key detail page
    And the page renders loading, empty, error, offline, and truncated states truthfully
    And a truncated list offers load more through the "next" relation

  @functional-requirement @web-acceptance @partial @req-platform-web-interface-018
  Scenario: Generate a key with policy eligibility
    Given the SPA has loaded the key generation route
    And the API root exposes a "generate" link relation
    When the administrator chooses algorithm and usage options
    Then only options allowed by the applicable policy are selectable
    And disallowed options are disabled with an explanation of the blocking rule
    And the policy is evaluated through the policies "evaluate" relation
    And after a successful generation the new key appears in the keys list

  @functional-requirement @web-acceptance @partial @req-platform-web-interface-019
  Scenario: Show key detail from the key record
    Given the SPA has loaded the key detail route from a keys list row
    When the key detail page is rendered
    Then it shows the key metadata from the key record
    And it exposes sign, verify, and destroy actions from the key record `_links`
    And destructive actions require an explicit confirmation before they proceed
    And the page renders loading, empty, error, offline, and truncated states truthfully

  @functional-requirement @web-acceptance @partial @req-platform-web-interface-020
  Scenario: Sign content through the sign relation with an audit record
    Given the SPA has loaded the signing route from a key detail page
    And the API root exposes a "sign" link relation
    When the administrator signs content with a selected key
    Then the signing request carries the content, the key handle, and the actor identity
    And the signing result is returned through the sign relation target
    And an audit record captures the key handle, content fingerprint, timestamp, and actor identity
    And the audit record is queryable from the audit trail

  @functional-requirement @web-acceptance @partial @req-platform-web-interface-021
  Scenario: List profiles from the profiles collection
    Given the API root exposes a "profiles" link relation
    And the SPA has loaded the profiles list route
    When the profiles list page is rendered
    Then it shows profile rows with name and status
    And each row links to the profile admit action
    And the page renders loading, empty, error, offline, and truncated states truthfully

  @functional-requirement @web-acceptance @partial @req-platform-web-interface-022
  Scenario: Admit a profile through the admit relation
    Given the SPA has loaded the profile admit route
    And the API root exposes an "admit" link relation
    When the administrator confirms admission of a profile
    Then the admit request is sent through the admit relation target
    And the profile status changes to admitted
    And the admitted profile appears in the profiles list with its status

  @functional-requirement @web-acceptance @partial @req-platform-web-interface-023
  Scenario: Evaluate a policy through the evaluate relation
    Given the SPA has loaded the policy evaluation route
    And the API root exposes an "evaluate" link relation
    When the administrator selects a policy and an input
    Then the evaluate request is sent through the evaluate relation target
    And the page shows the decision and the matching rules
    And the decision names the policy that produced it
