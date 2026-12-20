import { describe, expect, it } from "vitest";
import { skipToContent } from "./skip";

describe("skip link", () => {
  it("focuses content without changing the route hash", () => {
    const location = { hash: "#/findings" };
    let focused = "";
    const content = {
      focus() {
        focused = "content";
      },
    };
    const event = {
      prevented: false,
      preventDefault() {
        this.prevented = true;
      },
    };
    skipToContent(event, location, content);
    expect(event.prevented).toBe(true);
    expect(focused).toBe("content");
    expect(location.hash).toBe("#/findings");
  });
});
