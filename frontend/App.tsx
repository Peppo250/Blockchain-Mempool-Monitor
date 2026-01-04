import React, { useEffect, useState, useRef } from "react";
import { ethers } from "ethers";

const BACKEND = process.env.REACT_APP_BACKEND || "http://127.0.0.1:8000";

export default function App() {
  const [provider, setProvider] = useState<ethers.providers.Web3Provider | null>(null);
  const [signer, setSigner] = useState<ethers.Signer | null>(null);
  const [addr, setAddr] = useState<string>("");
  const [sseMsgs, setSseMsgs] = useState<string[]>([]);
  const [token, setToken] = useState<string | null>(null);
  const [role, setRole] = useState<string | null>(null);
  const eventRef = useRef<EventSource|null>(null);

  useEffect(()=> {
    // connect SSE
    const es = new EventSource(`${BACKEND}/sse/alerts`);
    eventRef.current = es;
    es.onmessage = e => {
      setSseMsgs(m => [e.data, ...m].slice(0,200));
    };
    es.onerror = e => {
      console.error("SSE err", e);
      es.close();
      setTimeout(()=> {
        // reconnect
        eventRef.current = new EventSource(`${BACKEND}/sse/alerts`);
      }, 2000);
    };
    return ()=> es.close();
  }, []);

  async function connectWallet(){
    if (!(window as any).ethereum) { alert("Install MetaMask"); return; }
    const p = new ethers.providers.Web3Provider((window as any).ethereum);
    await p.send("eth_requestAccounts", []);
    setProvider(p);
    const s = p.getSigner();
    setSigner(s);
    const a = await s.getAddress();
    setAddr(a);
  }

  async function login(username: string, password: string){
    const r = await fetch(BACKEND + "/auth/login", {
      method:"POST", headers: {"Content-Type":"application/json"},
      body: JSON.stringify({ username, password })
    });
    if (!r.ok) { alert("bad auth"); return; }
    const j = await r.json();
    setToken(j.token); setRole(j.role);
  }

  return (
    <div style={{ padding: 20, fontFamily: "Inter, sans-serif" }}>
      <h2>Mempool DApp (React)</h2>
      <div>
        <button onClick={connectWallet}>Connect Wallet</button>
        <div>Addr: {addr}</div>
      </div>

      <div style={{marginTop:16}}>
        <h3>Backend Login (for role actions)</h3>
        <button onClick={()=>login("admin","adminpass")}>Login admin</button>
        <button onClick={()=>login("operator","operpass")}>Login operator</button>
        <div>Role: {role}</div>
      </div>

      <div style={{marginTop:16}}>
        <h3>Live Alerts</h3>
        <div style={{ maxHeight: 300, overflow: "auto", background:"#0b1220", color:"#fff", padding:8 }}>
          {sseMsgs.map((m,i) => <div key={i} style={{ padding:6, borderBottom:"1px solid #222" }}>{m}</div>)}
        </div>
      </div>

      <div style={{marginTop:16}}>
        <h3>Simulate Attack</h3>
        <button onClick={async ()=> {
          const r = await fetch(BACKEND + "/api/simulate_attack", { method:"POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify({ type: "high_value", count: 2 })});
          const j = await r.json(); console.log(j);
          alert("simulation requested");
        }}>Run Sim</button>
      </div>
    </div>
  );
}
