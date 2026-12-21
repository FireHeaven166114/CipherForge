import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import indexHtml from "../../../index.html?raw";
import masterIcon from "../../../public/branding/cipherforge-icon.svg?raw";
import BrandMark from "./BrandMark";

// Only the names are read, so the files themselves are never loaded.
const BRANDING_FILES = Object.keys(import.meta.glob("../../../public/branding/*")).map((path) =>
  path.slice(path.lastIndexOf("/") + 1),
);

function iconLinks(): HTMLLinkElement[] {
  const page = new DOMParser().parseFromString(indexHtml, "text/html");
  return [...page.querySelectorAll<HTMLLinkElement>("link[rel~='icon']")];
}

function versionOf(address: string | null | undefined): string | undefined {
  return address?.match(/\?v=(\w+)/)?.[1];
}

describe("BrandMark", () => {
  it("is a decorative element painted with the master icon, and never an <img>, because the console renders no images", () => {
    const { container } = render(<BrandMark className="size-9" />);
    const mark = container.querySelector<HTMLElement>("span");

    expect(mark).toHaveAttribute("aria-hidden", "true");
    expect(mark).toHaveClass("size-9", "shrink-0");
    expect(mark?.style.backgroundImage).toMatch(/^url\("?\/branding\/cipherforge-icon\.svg\?v=\d+"?\)$/);
    expect(container.querySelector("img")).toBeNull();
  });

  it("carries the version of the favicon links, so one bump refreshes every copy", () => {
    const { container } = render(<BrandMark />);
    const version = versionOf(container.querySelector<HTMLElement>("span")?.style.backgroundImage);
    const links = iconLinks();

    expect(version).toBeDefined();
    expect(links.length).toBeGreaterThan(0);
    expect(links.map((link) => versionOf(link.getAttribute("href")))).toEqual(links.map(() => version));
  });
});

describe("the icon links in index.html", () => {
  it("point at files that exist in public/branding", () => {
    const links = iconLinks();

    expect(links.length).toBeGreaterThan(0);
    for (const link of links) {
      const href = link.getAttribute("href") ?? "";
      expect(href).toMatch(/^\/branding\/[\w.-]+\?v=\d+$/);
      expect(BRANDING_FILES).toContain(href.slice("/branding/".length).split("?")[0]);
    }
  });
});

describe("the master icon", () => {
  const svg = new DOMParser().parseFromString(masterIcon, "image/svg+xml");
  const SAFE_ELEMENTS = new Set(["svg", "title", "style", "g", "path", "circle"]);

  it("is a square, self-contained SVG with nothing in it that can run or load", () => {
    const elements = [...svg.querySelectorAll("*")];
    const attributes = elements.flatMap((element) => [...element.attributes].map((attribute) => attribute.name));

    expect(svg.querySelector("parsererror")).toBeNull();
    expect(svg.documentElement.getAttribute("viewBox")).toBe("0 0 512 512");
    expect(elements.map((element) => element.localName).filter((name) => !SAFE_ELEMENTS.has(name))).toEqual([]);
    expect(attributes.filter((name) => /^on|href$/i.test(name))).toEqual([]);
    // The namespace declaration is the one address the file may contain.
    expect(masterIcon.replace(/xmlns="[^"]*"/, "")).not.toMatch(/url\(|@import|https?:|data:|javascript:/i);
  });

  it("keeps three levels of detail, the two small ones hidden until a size query shows them", () => {
    const styles = svg.querySelector("style")?.textContent ?? "";

    expect(svg.querySelector("[id='cf-512']")).not.toBeNull();
    expect(svg.querySelector("[id='cf-32']")?.getAttribute("display")).toBe("none");
    expect(svg.querySelector("[id='cf-16']")?.getAttribute("display")).toBe("none");
    expect(styles).toContain("@media (max-width:40px)");
    expect(styles).toContain("@media (max-width:24px)");
  });
});
