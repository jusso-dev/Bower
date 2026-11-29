import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ErrorBoundary } from "./ErrorBoundary";

function Boom(): never {
  throw new Error("boom");
}

describe("ErrorBoundary", () => {
  it("renders a fallback alert when a child throws during render", () => {
    const spy = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      render(
        <ErrorBoundary>
          <Boom />
        </ErrorBoundary>
      );
      expect(screen.getByRole("alert")).toBeTruthy();
      expect(screen.getByText("Something went wrong")).toBeTruthy();
      expect(screen.getByRole("button", { name: "Reload console" })).toBeTruthy();
    } finally {
      spy.mockRestore();
    }
  });
});
