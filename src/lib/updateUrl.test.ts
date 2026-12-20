import { describe, expect, it } from "vitest";
import { isSameUpdateHost, isValidUpdateManifestUrl } from "./updateUrl";

describe("update URL policy", () => {
  it("accepts HTTPS URLs with a host and no credentials", () => {
    expect(isValidUpdateManifestUrl("https://updates.example.com/manifest.json")).toBe(true);
    expect(isValidUpdateManifestUrl("https://updates.example.com:443/manifest.json")).toBe(true);
  });

  it("rejects plain HTTP, credentials, missing hosts and non-HTTP schemes", () => {
    expect(isValidUpdateManifestUrl("http://updates.example.com/manifest.json")).toBe(false);
    expect(isValidUpdateManifestUrl("https://user:secret@updates.example.com/manifest.json")).toBe(false);
    expect(isValidUpdateManifestUrl("https://user@updates.example.com/manifest.json")).toBe(false);
    expect(isValidUpdateManifestUrl("https://@updates.example.com/manifest.json")).toBe(false);
    expect(isValidUpdateManifestUrl("https:////@updates.example.com/manifest.json")).toBe(false);
    expect(isValidUpdateManifestUrl("https://updates.example.com:443@evil.example/manifest.json")).toBe(false);
    expect(isValidUpdateManifestUrl("https://")).toBe(false);
    expect(isValidUpdateManifestUrl("blob:https://updates.example.com/id")).toBe(false);
    expect(isValidUpdateManifestUrl("/update-check")).toBe(false);
  });

  it("rejects credential-bearing query and fragment parameters", () => {
    const urls = [
      "https://updates.example.com/manifest.json?api_key=secret",
      "https://updates.example.com/manifest.json?token=secret",
      "https://updates.example.com/manifest.json?access_token=secret",
      "https://updates.example.com/manifest.json?authorization=secret",
      "https://updates.example.com/manifest.json?API%5FKEY=secret",
      "https://updates.example.com/manifest.json?api-key=secret",
      "https://updates.example.com/manifest.json?apiKey=secret",
      "https://updates.example.com/manifest.json?sessionToken=secret",
      "https://updates.example.com/manifest.json?api%252Fkey=secret",
      "https://updates.example.com/manifest.json?foo=bar;api_key=secret",
      "https://updates.example.com/manifest.json?foo=bar%26api_key%3Dsecret",
      "https://updates.example.com/manifest.json?foo=bar%2526api_key%253Dsecret",
      "https://updates.example.com/manifest.json?foo=bar/api_key:secret",
      "https://updates.example.com/manifest.json?api_key%3Dsecret",
      "https://updates.example.com/manifest.json#api_key=secret",
      "https://updates.example.com/manifest.json#?token=secret",
      "https://updates.example.com/manifest.json#ACCESS_TOKEN=secret",
      "https://updates.example.com/manifest.json#/manifest?api_key=secret",
      "https://updates.example.com/manifest.json#foo=bar?api_key=secret",
      "https://updates.example.com/manifest.json#api_key:secret",
      "https://updates.example.com/manifest.json#foo=bar/api_key=secret",
      "https://updates.example.com/manifest.json#foo=bar/api_key:secret",
      "https://updates.example.com/manifest.json#/foo/api/key=secret",
      "https://updates.example.com/manifest.json#/foo/api/key:secret",
    ];
    for (const raw of urls) {
      expect(isValidUpdateManifestUrl(raw), raw).toBe(false);
    }
  });

  it("allows non-credential query and fragment parameters", () => {
    const urls = [
      "https://updates.example.com/manifest.json?channel=stable&lang=de",
      "https://updates.example.com/manifest.json#release",
      "https://updates.example.com/manifest.json?next=/docs/token",
      "https://updates.example.com/manifest.json?next=/docs/token:foo",
      "https://updates.example.com/manifest.json?monkey=value",
      "https://updates.example.com/manifest.json?keyboard=value",
      "https://updates.example.com/manifest.json?tokenizer=value",
      "https://updates.example.com/manifest.json?secretary=value",
      "https://updates.example.com/manifest.json?passwordless=value",
      "https://updates.example.com/manifest.json?foo=100%25",
      "https://updates.example.com/manifest.json?foo=100%2525",
      "https://updates.example.com/manifest.json#/docs/token",
      "https://updates.example.com/manifest.json#release?foo=bar",
    ];
    for (const raw of urls) {
      expect(isValidUpdateManifestUrl(raw), raw).toBe(true);
    }
  });

  it("requires the download host and effective port to match the manifest", () => {
    const manifest = "https://updates.example.com/manifest.json";
    expect(isSameUpdateHost("https://updates.example.com/download", manifest)).toBe(true);
    expect(isSameUpdateHost("https://updates.example.com:443/download", manifest)).toBe(true);
    expect(isSameUpdateHost("https://evil.example.com/download", manifest)).toBe(false);
    expect(isSameUpdateHost("https://updates.example.com:444/download", manifest)).toBe(false);
    expect(isSameUpdateHost("http://updates.example.com/download", manifest)).toBe(false);
    expect(isSameUpdateHost("https://updates.example.com/download?api_key=secret", manifest)).toBe(false);
    expect(isSameUpdateHost("https://updates.example.com/download", "https://updates.example.com/manifest.json#token=secret")).toBe(false);
  });
});
