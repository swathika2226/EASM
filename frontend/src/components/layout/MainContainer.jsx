/**
 * Main content container enforcing SentinelScope's #0B1120 canvas,
 * max-width layout, and responsive spacing.
 */
export default function MainContainer({ children, className = '' }) {
  return (
    <main className={`flex-1 bg-[#0B1120] ${className}`}>
      <div className="mx-auto w-full max-w-7xl px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
        {children}
      </div>
    </main>
  );
}
