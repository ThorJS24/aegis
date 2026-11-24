import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { AttackerTerminal, type TerminalApi } from "../components/AttackerTerminal";

const api = (over: Partial<TerminalApi> = {}): TerminalApi => ({
  exec: vi.fn(async (line: string) => [{ t: `ran: ${line}`, tone: "ok" }]), commands: ["help", "curl", "clear", "history"], examples: ["curl /signin -d \"username=admin' --&password=x\""],
  banner: [{ t: "welcome", tone: "dim" }], prompt: "attacker@kali:~$", title: "attacker@kali: ~", ...over,
});

describe("attacker terminal", () => {
  it("runs what is typed and prints the answer", async () => {
    const a = api();
    render(<AttackerTerminal id="t1" api={a} />);
    const u = userEvent.setup();
    await u.type(screen.getByLabelText("Command"), "help{Enter}");
    expect(await screen.findByText("ran: help")).toBeTruthy();
    expect(a.exec).toHaveBeenCalledWith("help");
  });

  it("puts an example in the prompt to be edited, and sends nothing until Enter", async () => {
    const a = api();
    render(<AttackerTerminal id="t2" api={a} />);
    const u = userEvent.setup();
    await u.click(screen.getByRole("button", { name: /curl \/signin/ }));
    const box = screen.getByLabelText("Command") as HTMLInputElement;
    expect(box.value).toContain("username=admin' --");
    expect(a.exec).not.toHaveBeenCalled();
    await u.clear(box);
    await u.type(box, "curl /signin -d \"username=asha.rao&password=welcome123\"{Enter}");
    await waitFor(() => expect(a.exec).toHaveBeenCalledWith("curl /signin -d \"username=asha.rao&password=welcome123\""));
  });

  it("walks the history with the arrow keys, completes a command with Tab and clears the screen", async () => {
    const a = api();
    render(<AttackerTerminal id="t3" api={a} />);
    const u = userEvent.setup();
    const box = screen.getByLabelText("Command") as HTMLInputElement;
    await u.type(box, "help{Enter}");
    await screen.findByText("ran: help");
    await u.type(box, "{ArrowUp}");
    expect(box.value).toBe("help");
    await u.clear(box);
    await u.type(box, "cu{Tab}");
    expect(box.value).toBe("curl ");
    await u.clear(box);
    await u.type(box, "clear{Enter}");
    await waitFor(() => expect(screen.queryByText("ran: help")).toBeNull());
  });

  it("does not run anything for someone who may not", async () => {
    const a = api({ disabled: true, disabledNote: "Sending needs the analyst role." });
    render(<AttackerTerminal id="t4" api={a} />);
    expect((screen.getByLabelText("Command") as HTMLInputElement).disabled).toBe(true);
    expect(screen.getByRole("button", { name: /curl \/signin/ }).hasAttribute("disabled")).toBe(true);
  });
});
