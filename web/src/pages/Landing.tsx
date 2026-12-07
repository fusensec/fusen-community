import MarketingNav from "../components/marketing/MarketingNav";
import MarketingFooter from "../components/marketing/MarketingFooter";
import Hero from "../components/marketing/Hero";
import TrustBar from "../components/marketing/TrustBar";
import FeaturesGrid from "../components/marketing/FeaturesGrid";
import ProofSection from "../components/marketing/ProofSection";
import ScanControl from "../components/marketing/ScanControl";
import CorrelationShowcase from "../components/marketing/CorrelationShowcase";
import HowItWorks from "../components/marketing/HowItWorks";
import TrialExplainer from "../components/marketing/TrialExplainer";
import DeploymentOptions from "../components/marketing/DeploymentOptions";
import FinalCTA from "../components/marketing/FinalCTA";

export default function Landing() {
  return (
    <div className="min-h-screen bg-slate-950">
      <MarketingNav />
      <main>
        <Hero />
        <TrustBar />
        <FeaturesGrid />
        <ProofSection />
        <ScanControl />
        <CorrelationShowcase />
        <HowItWorks />
        <TrialExplainer />
        <DeploymentOptions />
        <FinalCTA />
      </main>
      <MarketingFooter />
    </div>
  );
}