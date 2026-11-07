// A white box with a title, like a settings section on a router page.
export default function Panel({ title, children, headingLevel = 2 }) {
  const Heading = `h${headingLevel}`;
  return (
    <section className="panel">
      <Heading className="panel-title">{title}</Heading>
      <div className="panel-body">{children}</div>
    </section>
  );
}
