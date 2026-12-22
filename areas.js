// Research areas shown under the name. Each publication is defined once in
// areaPubs and referenced by key from every area it belongs to.
const areaPubs = {
  hiddenbench: {
    title: "Systematic Failures in Collective Reasoning under Distributed Information in Multi-Agent LLMs",
    venue: "ICML 2026",
    url: "https://icml.cc/virtual/2026/poster/62206"
  },
  greed: {
    title: "Spontaneous Giving and Calculated Greed in Language Models",
    venue: "EMNLP 2025",
    url: "https://aclanthology.org/2025.emnlp-main.267/"
  },
  whatif: {
    title: "WhatIf: Interactive Exploration of Large-Scale LLM Agent Simulations for Policy Reasoning",
    venue: "UIST 2026",
    url: "https://dl.acm.org/doi/10.1145/3830398.3830720"
  },
  actions: {
    title: "Actions Speak Louder than Words: Agent Decisions Reveal Implicit Biases in Language Models",
    venue: "FAccT 2025",
    url: "https://dl.acm.org/doi/full/10.1145/3715275.3732212"
  },
  caveat: {
    title: "CAVEAT: Towards Robust Computer-Use Agents in Incentive-Misaligned Environments",
    venue: "ICLR 2027",
    url: "https://www.microsoft.com/en-us/research/publication/caveat-towards-robust-computer-use-agents-in-incentive-misaligned-environments/"
  },
  wicked: {
    title: "When What to Model Is Unclear: Developing Social Simulations for Wicked Policy Problems",
    venue: "CHI 2027",
    url: "https://arxiv.org/abs/2612.30558"
  },
  policy: {
    title: "What Makes LLM Agent Simulations Useful for Policy Practice? An Iterative Design Study in Emergency Preparedness",
    venue: "Preprint",
    url: "https://arxiv.org/abs/2509.21868"
  },
  spabc: {
    title: "How Well Can LLM Agents Simulate End-User Security and Privacy Attitudes and Behaviors?",
    venue: "Preprint",
    url: "https://arxiv.org/abs/2602.18464"
  },
  frontier: {
    title: "Model Capacity Frontier: A Development Framework for LLM-Supported Social Simulation",
    venue: "AAMAS 2027 Findings",
    url: "https://arxiv.org/abs/2610.24168"
  },
  atlas: {
    title: "A Crowd-Audited Atlas of Implicit Bias in LLM-Powered Agents",
    venue: "Preprint",
    url: "https://arxiv.org/abs/2611.21376"
  },
  eduwild: {
    title: "EduWild: How Teacher-Configured Chatbots Fail in Real-World Use and How to Fix Them",
    venue: "Preprint",
    url: "https://arxiv.org/abs/2610.23530"
  },
  reflectsim: {
    title: "ReflectSim: An LLM-Based Rehearsal System for Student Academia and Life Supporters to Reflect on Communication Strategies with Students",
    venue: "Preprint",
    url: "https://yuxuanli.com/forthcoming/"
  },
  easylan: {
    title: "A Human-Computer Collaborative Tool for Training a Single Large Language Model Agent into a Network through Few Examples",
    venue: "Preprint",
    url: "https://arxiv.org/abs/2404.15974"
  },
  sayrea: {
    title: "Say Your Reason: Extract Contextual Rules In Situ for Context-aware Service Recommendation",
    venue: "Preprint",
    url: "https://arxiv.org/abs/2408.13977"
  },
  polisim27: {
    title: "PoliSim@CHI 2027: Building Shared Infrastructure for LLM Agent Simulation in Policy",
    venue: "CHI 2027",
    url: "https://polisim.net/"
  },
  polisim26: {
    title: "PoliSim@CHI 2026: LLM Agent Simulation for Policy",
    venue: "CHI 2026",
    url: "https://polisim.net/"
  }
};

// id must match the data-area attribute of the keyword button in index.html.
const areas = [
  {
    id: "multi-agent",
    papers: ["hiddenbench", "greed", "easylan"]
  },
  {
    id: "simulation",
    papers: ["wicked", "whatif", "actions", "frontier", "policy", "spabc", "atlas", "reflectsim"],
    workshops: ["polisim27", "polisim26"]
  },
  {
    id: "personal-agent",
    papers: ["caveat", "actions", "atlas", "eduwild", "sayrea"]
  }
];
