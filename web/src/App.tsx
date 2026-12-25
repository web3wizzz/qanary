import { CliSection } from "./components/CliSection";
import { DemoSection } from "./components/DemoSection";
import { Footer } from "./components/Footer";
import { Header } from "./components/Header";
import { Hero } from "./components/Hero";
import { LimitationsSection } from "./components/LimitationsSection";
import { RiskSection } from "./components/RiskSection";

export default function App() {
  return (
    <div className="min-h-screen bg-ink text-bone">
      <a
        href="#main"
        className="sr-only z-50 bg-canary px-4 py-3 text-sm font-bold text-ink focus:not-sr-only focus:absolute focus:left-4 focus:top-4"
      >
        Skip to main content
      </a>
      <Header />
      <main id="main">
        <Hero />
        <DemoSection />
        <RiskSection />
        <CliSection />
        <LimitationsSection />
      </main>
      <Footer />
    </div>
  );
}
