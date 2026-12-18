import { describe, expect, it } from "vitest";
import { aiEndpointNeedsWarning } from "./ai";

describe("aiEndpointNeedsWarning (P3.23)", () => {
  it("empty / unset uses the engine default local address — no warning", () => {
    expect(aiEndpointNeedsWarning(null)).toBe(false);
    expect(aiEndpointNeedsWarning(undefined)).toBe(false);
    expect(aiEndpointNeedsWarning("")).toBe(false);
    expect(aiEndpointNeedsWarning("   ")).toBe(false);
  });

  it("loopback over plain http is fine — nothing leaves the machine", () => {
    expect(aiEndpointNeedsWarning("http://localhost:11434")).toBe(false);
    expect(aiEndpointNeedsWarning("http://127.0.0.1:8080/v1")).toBe(false);
    expect(aiEndpointNeedsWarning("http://[::1]:11434")).toBe(false);
    expect(aiEndpointNeedsWarning("http://my-model.localhost:11434")).toBe(false);
    // scheme-less behaves like Ollama & co: defaults to http on loopback
    expect(aiEndpointNeedsWarning("localhost:11434")).toBe(false);
  });

  it("https is a conscious provider choice — no warning", () => {
    expect(aiEndpointNeedsWarning("https://api.openai.com/v1")).toBe(false);
    expect(aiEndpointNeedsWarning("https://gpu-box.internal:8443/v1")).toBe(false);
  });

  it("plain http off this machine sends prompts + key unencrypted — warning", () => {
    expect(aiEndpointNeedsWarning("http://192.168.1.10:11434")).toBe(true);
    expect(aiEndpointNeedsWarning("http://gpu-box.local:11434/v1")).toBe(true);
    // scheme-less network address: http is the implied scheme
    expect(aiEndpointNeedsWarning("192.168.1.10:11434")).toBe(true);
  });

  it("unparseable or exotic schemes cannot be verified — warning", () => {
    expect(aiEndpointNeedsWarning("not a url")).toBe(true);
    expect(aiEndpointNeedsWarning("ftp://models.example.com")).toBe(true);
  });
});
