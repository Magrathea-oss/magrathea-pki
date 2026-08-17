export function UnknownRoutePage() {
  return (
    <div className="page">
      <h1>Unknown Route</h1>
      <div className="status status-error" role="alert">
        No route matched this hash URL.
      </div>
    </div>
  );
}
