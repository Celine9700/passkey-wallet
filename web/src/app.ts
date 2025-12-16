import profile from "@profile";
import { formatUnits, parseUnits, WalletClient, WalletError, type Preview, type Profile, type Session, type Status } from "@passkey-wallet/sdk";

const pinned = profile as unknown as Profile;
const wallet = new WalletClient({ baseUrl: "", tenantKey: "pk_test_acme", profile: pinned, storage: localStorage });
const units = (v: string) => formatUnits(v, pinned.token.decimals);

const $ = <T extends HTMLElement = HTMLElement>(id: string): T => {
  const e = document.getElementById(id);
  if (!e) throw new Error(`missing element ${id}`);
  return e as T;
};
const text = (id: string, v: string) => ($(id).textContent = v);
const screens = ["start", "backup", "home", "disclosure", "approve", "result"] as const;

function show(name: (typeof screens)[number]): void {
  for (const s of screens) $(s).hidden = s !== name;
  $(name).querySelector<HTMLElement>("h1")?.focus(); // moves screen readers to the new screen
}

/** Run one action at a time. Disable the buttons until it finishes and announce any errors. */
async function run(message: string, f: () => Promise<void>): Promise<void> {
  const buttons = [...document.querySelectorAll("button")];
  text("alert", "");
  text("busy", message);
  for (const b of buttons) b.disabled = true;
  try {
    await f();
  } catch (e) {
    text("alert", describe(e));
  } finally {
    text("busy", "");
    for (const b of buttons) b.disabled = false;
  }
}

function describe(e: unknown): string {
  if (!(e instanceof WalletError)) {
    console.error(e);
    return "Something went wrong. Nothing was approved. Reload the page and try again.";
  }
  switch (e.code) {
    case "over_daily_limit":
      return `This is above today's limit. You can still spend ${units(String(e.details.remaining))} TEST6 today.`;
    case "sponsor_refused":
    case "sponsor_unavailable":
      return "The network fee sponsor said no. You were not charged. Try again later.";
    case "user_declined":
      return "You cancelled the passkey request. Nothing was sent.";
    case "session_inactive":
      return "This permission was revoked or has ended.";
    case "unauthorized":
      return "This passkey no longer has access here. Sign in again.";
    case "recovery_not_ready":
      return `The 24 hour delay is not over. You can finish after ${time(Number(e.details.readyAt))}.`;
    case "quote_expired":
    case "quote_superseded":
      return "This offer expired. Go back and review it again.";
    case "unresolved_operation":
      return "An earlier operation has no final result yet. Wait for it before starting another.";
    default:
      return `${e.message}.`.replace("..", ".");
  }
}

let current: Preview | undefined;
let currentSession: Session | undefined; // Reloading drops this session. Store the CryptoKey in IndexedDB if it needs to survive a reload.
let grantedSession: { session: Session; preview: Preview } | undefined;

const titles: Record<string, string> = {
  pay: "Approve this payment", setBackup: "Approve your backup passkey", grantSession: "Approve this permission", revokeSession: "Revoke this permission",
  startRecovery: "Start passkey replacement", finalizeRecovery: "Finish passkey replacement", cancelRecovery: "Cancel passkey replacement",
};

const time = (seconds: number) => `${new Date(seconds * 1000).toISOString().replace("T", " ").slice(0, 19)} UTC`;

function list(id: string, rows: [string, string | undefined][]): void {
  $(id).replaceChildren(...rows.filter(([, v]) => v).flatMap(([k, v]) => {
    const [dt, dd] = [document.createElement("dt"), document.createElement("dd")];
    dt.textContent = k;
    dd.textContent = v!;
    return [dt, dd];
  }));
}

function review(p: Preview): void {
  current = p;
  const t = p.terms;
  text("approve-title", titles[t.action ?? "pay"] ?? "Review");
  list("preview", [
    ["Amount", "amountBaseUnits" in t ? `${units(t.amountBaseUnits)} ${t.token}` : undefined],
    ["Up to", "budgetBaseUnits" in t ? `${units(t.budgetBaseUnits)} ${pinned.token.symbol} in total` : undefined],
    ["Until", "budgetBaseUnits" in t ? time(t.validUntil) : undefined],
    ["To", "recipient" in t ? t.recipient : undefined],
    ["Address", p.recipientAddress],
    ["Network", `${p.network}, chain ${p.chainId} (${p.networkKind})`],
    ["Fee you pay", "0"],
    ["Fee sponsor", p.sponsor],
    ["Offer ends", time(p.expiresAt)],
    ["Operation", p.operationHash],
  ]);
  show("approve");
}

const outcome: Record<string, [string, string]> = {
  confirmed: ["Confirmed", "The network has recorded it."],
  included: ["Almost done", "It is in a block and waiting for confirmations."],
  submitted: ["Sent", "Waiting for the network."],
  approved: ["Sending", "Waiting for the network."],
  unknown: ["Result unknown", "We do not know yet whether this went through. Do not repeat it. This page keeps checking."],
  failed: ["Did not go through", "The network rejected it. Your money and today's allowance are unchanged by it."],
  expired: ["Expired", "It was never recorded and can no longer happen. You can start again."],
};
const final = (s: Status) => ["confirmed", "failed", "expired"].includes(s.state);

async function follow(requestId: string, first?: Status): Promise<void> {
  let s = first;
  show("result");
  for (let delay = 200; ; delay = Math.min(delay * 1.5, 3000)) {
    if (s) {
      const [title, body] = outcome[s.state] ?? ["Working", ""];
      text("result-title", title);
      text("result-text", s.state === "failed" && s.reason ? `${body} Reason: ${s.reason}` : body);
      $("result").dataset.state = s.state;
      list("receipt", [
        ["Request", s.requestId],
        ["Operation", s.operationHash],
        ["Transaction", s.transactionHash],
        ["Block", s.blockNumber ? String(s.blockNumber) : undefined],
        ["Network", s.networkKind === "simulated" ? "simulated, no real value" : s.networkKind],
        ["Balance", s.accountState && `${units(s.accountState.balance)} TEST6`],
        ["Left today", s.accountState && `${units(s.accountState.remainingToday)} TEST6`],
      ]);
      if (final(s)) return;
    }
    $("done").hidden = true;
    await new Promise((r) => setTimeout(r, delay));
    try {
      s = await wallet.getStatus(requestId);
    } catch (e) {
      if (!(e instanceof WalletError) || !["offline", "unavailable"].includes(e.code)) throw e;
      text("result-title", outcome.unknown![0]);
      text("result-text", outcome.unknown![1]);
      $("result").dataset.state = "unknown";
    }
  }
}

async function finishAction(p: Preview, session?: Session): Promise<void> {
  const s = await wallet.submit(p, session);
  try {
    await follow(p.requestId, s);
  } finally {
    $("done").hidden = false;
  }
  if ($("result").dataset.state !== "confirmed") return;
  if (p.terms.action === "grantSession") grantedSession = { session: currentSession!, preview: p };
  if (p.terms.action === "revokeSession" || p.terms.action === "finalizeRecovery") grantedSession = undefined;
}

async function home(): Promise<void> {
  if (!wallet.account) return show("start");
  const st = await wallet.accountState().catch((e: unknown) => {
    if (e instanceof WalletError && e.code === "unauthorized") show("start");
    throw e;
  });
  if (!st.deployed || /^0x0+$/.test(st.backupX)) return show("backup");
  text("balance", units(st.balance));
  text("left", units(st.remainingToday));
  text("limit", units(st.dailyLimit));
  text("account", st.account);
  const meter = $<HTMLProgressElement>("allowance");
  meter.max = Number(st.dailyLimit);
  meter.value = Number(st.remainingToday);
  $("recovery").hidden = st.recoveryReadyAt === 0;
  text("ready-at", time(st.recoveryReadyAt));
  $("active-session").hidden = !grantedSession;
  if (grantedSession) {
    const t = grantedSession.preview.terms;
    if ("budgetBaseUnits" in t) text("session-text", `Up to ${units(t.budgetBaseUnits)} TEST6 to ${t.recipient}, until ${time(t.validUntil)}.`);
  }
  show("home");
}

const click = (id: string, message: string, f: () => Promise<void>) => $(id).addEventListener("click", () => void run(message, f));
const id = () => `buy-${crypto.randomUUID()}`;
const dev = async (path: string, body: unknown) => {
  const r = await fetch(`/dev/${path}`, { method: "POST", body: JSON.stringify(body) });
  if (!r.ok) throw new Error(`local control failed: ${await r.text()}`);
};

click("create", "Follow the passkey prompts.", async () => {
  const account = await wallet.enroll();
  if (pinned.kind === "simulated") await dev("fund", { account });
  await home();
});
click("add-backup", "Follow the passkey prompts.", async () => review(await wallet.enrollBackup()));
click("recover", "Use your backup passkey.", async () => review(await wallet.recover()));
click("finish-recovery", "Preparing.", async () => review(await wallet.finishRecovery()));
click("cancel-recovery", "Preparing.", async () => review(await wallet.cancelRecovery()));
click("back", "", home);
click("done", "", async () => {
  wallet.acknowledge();
  await home();
});
click("confirm", "Use your passkey.", async () => {
  if (current) await finishAction(current);
});

let payment: { requestId: string; recipient: string; amountBaseUnits: string } | undefined;
$("pay").addEventListener("submit", (e) => {
  e.preventDefault();
  void run("", async () => {
    payment = { requestId: id(), recipient: $<HTMLSelectElement>("recipient").value, amountBaseUnits: parseUnits($<HTMLInputElement>("amount").value, pinned.token.decimals) };
    show("disclosure");
  });
});
const preparePayment = async () => review(await wallet.prepare({ ...payment!, token: pinned.token.symbol }));
click("decline", "Asking for an offer.", async () => {
  try {
    await preparePayment();
  } catch (e) {
    await home();
    throw e;
  }
});
click("share", "Sharing your membership.", async () => {
  // A failed disclosure must not block the payment.
  const shared = await wallet.shareMembership(payment!.requestId).then(() => true, () => false);
  await preparePayment();
  if (!shared) text("alert", "Your membership was not shared. You can still pay.");
});

$("session").addEventListener("submit", (e) => {
  e.preventDefault();
  void run("Preparing.", async () => {
    const g = await wallet.grantSession({ recipient: $<HTMLSelectElement>("recipient").value, budgetBaseUnits: parseUnits($<HTMLInputElement>("budget").value, pinned.token.decimals), seconds: 3600 });
    currentSession = g.session;
    review(g.preview);
  });
});
click("session-pay", "Paying.", async () => {
  const { session, preview } = grantedSession!;
  const recipient = "recipient" in preview.terms ? preview.terms.recipient : "";
  const p = await wallet.prepare({ action: "sessionPay", requestId: id(), token: pinned.token.symbol, recipient, amountBaseUnits: parseUnits("1", pinned.token.decimals), sessionId: session.id });
  await finishAction(p, session);
});
click("revoke", "Preparing.", async () => review(await wallet.revoke(grantedSession!.session.id)));

click("advance", "Moving the clock.", async () => {
  await dev("advance", { seconds: 86400 });
  await home();
});
click("refuse", "", async () => {
  const on = $("refuse").getAttribute("aria-pressed") !== "true";
  await dev("sponsor", { refuse: on });
  $("refuse").setAttribute("aria-pressed", String(on));
});

text("network", pinned.kind === "simulated" ? "Simulated network. No real money." : `Test network ${pinned.chainId}. No real money.`);
$("local-tools").hidden = pinned.kind !== "simulated";
$("recipient").replaceChildren(...Object.keys(pinned.recipients ?? {}).map((r) => new Option(r, r)));

void run("Loading.", async () => {
  const pending = wallet.pendingRequest;
  if (!wallet.account || !pending) return home();
  try {
    await follow(pending); // resume tracking the original operation after a reload
  } catch (e) {
    if (e instanceof WalletError && e.code === "not_found") {
      wallet.acknowledge();
      return home();
    }
    if (e instanceof WalletError && e.code === "unauthorized") show("start");
    throw e;
  } finally {
    $("done").hidden = false;
  }
});
