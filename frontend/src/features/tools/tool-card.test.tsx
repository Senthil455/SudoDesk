import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ToolCard } from "@/components/tool-card";
import type { Tool } from "@/types";

const tool: Tool = {
  id: "nmap",
  name: "Nmap",
  description: "Host discovery and port scanning for authorized networks.",
  category: "network-security",
  category_name: "Network Security",
  icon: "radar",
  version: "7.9x",
  runtime: "binary",
  enabled: true,
  available: false,
  availability_reason: "nmap binary not installed in the worker",
  status: "unavailable",
  favorite: false,
  requires_authorization: true,
  requires_file: false,
  requires_network: true,
  danger_level: "high",
  tags: ["network"],
  launch_route: null,
  supports_jobs: true,
  output_format: "text",
  docs_markdown: "Docs",
  notes: "",
  network_policy: "lab",
  parameters: [],
  profiles: [],
};

describe("ToolCard", () => {
  it("renders real availability instead of pretending the tool works", () => {
    const client = new QueryClient();
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <ToolCard tool={tool} />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    expect(screen.getByText("Nmap")).toBeInTheDocument();
    expect(screen.getByText("unavailable")).toBeInTheDocument();
    expect(screen.getByText(/nmap binary not installed/i)).toBeInTheDocument();
    expect(screen.getByText("Auth required")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /details/i })).toBeInTheDocument();
  });
});
