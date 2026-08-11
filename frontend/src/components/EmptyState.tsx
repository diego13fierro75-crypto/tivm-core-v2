export function EmptyState({ title, detail }: { title: string; detail: string }) {
  return (
    <section className="state-panel empty">
      <span className="state-icon" aria-hidden="true">○</span>
      <h2>{title}</h2>
      <p>{detail}</p>
    </section>
  );
}
