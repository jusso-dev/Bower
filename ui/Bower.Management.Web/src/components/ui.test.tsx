import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Collector } from "../types";
import { ErrorBoundary } from "./ErrorBoundary";
import { CollectorTable, CopyButton, CoverageRow, Metric, Page, ResourceState } from "./ui";

const base: Collector = {
  id: "c1",
  machineName: "app-01",
  environment: "production",
  version: "0.1.0",
  status: "Active",
  principalObjectId: "p",
  firstSeenAt: "2026-10-08T00:00:00Z",
  lastSeenAt: "2026-10-08T00:00:00Z",
  configurationHash: "sha256:c",
  policyHash: "sha256:abcdef0123456789",
  queueDepth: 0,
  deliveryStatus: "healthy",
  sources: [],
  outputs: []
};

describe("Collector table policy and dead-letter state", () => {
  afterEach(() => cleanup());

  it("shows in-sync, drifted and unassigned policy states", () => {
    render(
      <CollectorTable
        collectors={[
          { ...base, id: "sync", desiredPolicyHash: base.policyHash, policyInSync: true },
          { ...base, id: "drift", policyHash: "SHA256:fedcba9876543210\n", desiredPolicyHash: "sha256:other", policyInSync: false, deadLettered: 3 },
          { ...base, id: "unset", policyHash: "   ", policyInSync: null }
        ]}
      />
    );

    expect(screen.getByText("In sync · abcdef01")).toBeTruthy();
    expect(screen.getByText("Drift · fedcba98")).toBeTruthy();
    expect(screen.getByText("Unassigned · not reported")).toBeTruthy();
    expect(screen.getByText("3 dead-lettered")).toBeTruthy();
    // No privacy profile version assigned to any of them.
    expect(screen.getAllByText("Unassigned")).toHaveLength(3);
  });

  it("announces loading state and offers retry button on ResourceState errors", () => {
    const { rerender } = render(
      <ResourceState loading={true} error={null} data={null}>
        {() => <div>loaded</div>}
      </ResourceState>
    );
    const loading = screen.getByRole("status", { name: "Loading" });
    expect(loading.getAttribute("aria-busy")).toBe("true");

    const retry = vi.fn();
    rerender(
      <ResourceState loading={false} error="Management API unavailable." data={null} onRetry={retry}>
        {() => <div>loaded</div>}
      </ResourceState>
    );
    expect(screen.getByRole("alert").textContent).toContain("Could not load this view. Management API unavailable.");
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(retry).toHaveBeenCalledTimes(1);
  });

  it("updates document.title in Page and restores the default title on unmount", () => {
    const { unmount } = render(
      <MemoryRouter initialEntries={["/overview"]}>
        <Page title="Fleet posture" description="Overview description">
          <div>content</div>
        </Page>
      </MemoryRouter>
    );
    expect(document.title).toBe("Fleet posture - Bower Management");
    unmount();
    expect(document.title).toBe("Bower Management");
  });

  it("resets CopyButton status when text changes and clamps CoverageRow percentages", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true
    });

    const { rerender } = render(<CopyButton text="token-one" label="Copy token" />);
    fireEvent.click(screen.getByRole("button", { name: "Copy token" }));
    await waitFor(() => expect(screen.getByRole("status").textContent).toBe("Copied."));
    expect(writeText).toHaveBeenCalledWith("token-one");

    rerender(<CopyButton text="token-two" label="Copy token" />);
    expect(screen.getByRole("status").textContent).toBe("");

    rerender(<CoverageRow label="Healthy collectors" value={15} total={10} />);
    const progress = screen.getByRole("progressbar", { name: "Healthy collectors: 100%" });
    expect(progress.getAttribute("value")).toBe("100");
  });

  it("guards CoverageRow and Metric against NaN and non-finite numbers", () => {
    const { rerender } = render(<CoverageRow label="Reporting" value={Number.NaN} total={10} />);
    let progress = screen.getByRole("progressbar", { name: "Reporting: 0%" });
    expect(progress.getAttribute("value")).toBe("0");
    expect(screen.getByText("0")).toBeTruthy();

    rerender(<CoverageRow label="Reporting" value={Number.POSITIVE_INFINITY} total={Number.POSITIVE_INFINITY} />);
    progress = screen.getByRole("progressbar", { name: "Reporting: 0%" });
    expect(progress.getAttribute("value")).toBe("0");

    rerender(<CoverageRow label="Reporting" value={5} total={Number.NaN} />);
    progress = screen.getByRole("progressbar", { name: "Reporting: 0%" });
    expect(progress.getAttribute("value")).toBe("0");

    rerender(<Metric label="Queued" value={Number.NaN} />);
    expect(screen.getByText("0")).toBeTruthy();
  });

  it("handles synchronous CopyButton errors, ignores stale promises, and tolerates non-finite collector metrics", async () => {
    Object.defineProperty(navigator, "clipboard", {
      value: {
        writeText: () => {
          throw new Error("denied synchronously");
        }
      },
      configurable: true
    });

    const { container, rerender } = render(<CopyButton text="secret-1" label="Copy value" />);
    fireEvent.click(screen.getByRole("button", { name: "Copy value" }));
    expect(screen.getByRole("status").textContent).toContain("Copy is not available here");

    let resolveFirst!: () => void;
    const firstPromise = new Promise<void>((resolve) => {
      resolveFirst = resolve;
    });
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText: vi.fn().mockReturnValue(firstPromise) },
      configurable: true
    });

    rerender(<CopyButton text="secret-2" label="Copy value" />);
    fireEvent.click(screen.getByRole("button", { name: "Copy value" }));
    rerender(<CopyButton text="secret-3" label="Copy value" />);
    resolveFirst();
    await Promise.resolve();
    expect(screen.getByRole("status").textContent).toBe("");

    rerender(
      <CollectorTable
        collectors={[{ ...base, id: "nan-depth", queueDepth: Number.NaN, deadLettered: Number.NaN }]}
      />
    );
    expect(container.querySelector('td[data-label="Queue"]')?.textContent).toBe("0");
    expect(screen.queryByText(/dead-lettered/)).toBeNull();
  });

  it("recovers from render errors in ErrorBoundary when Try again is clicked", () => {
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);
    let shouldThrow = true;
    function FlakyChild() {
      if (shouldThrow) {
        throw new Error("boom");
      }
      return <div>Recovered view</div>;
    }

    try {
      render(
        <ErrorBoundary>
          <FlakyChild />
        </ErrorBoundary>
      );
      expect(screen.getByRole("alert").textContent).toContain("Something went wrong");
      shouldThrow = false;
      fireEvent.click(screen.getByRole("button", { name: "Try again" }));
      expect(screen.getByText("Recovered view")).toBeTruthy();
    } finally {
      errorSpy.mockRestore();
    }
  });
});
