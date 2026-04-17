#!/usr/bin/env python3
"""
Servidor de leilão eletrônico distribuído.
- TCP: login comprador, lances, estado e notificações em tempo real.
- UDP: alertas leves (porta configurável).
- Threads: uma thread por cliente TCP + thread dedicada ao UDP.
- Interface Tk do leiloeiro (cadastro / encerrar) no mesmo processo, salvo --no-gui.
Persistência: histórico completo em arquivo ao encerrar o leilão.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import queue
import socket
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk

from crypto_sessao import decrypt_json, encrypt_json, load_key_material


def _pbkdf2_verify(password: str, salt_b64: str, expected_hex: str) -> bool:
    try:
        salt = base64.b64decode(salt_b64)
        h = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100000).hex()
        return h == expected_hex
    except Exception:
        return False


def _load_users(path: str) -> Dict[str, Any]:
    if not os.path.isfile(path):
        return {}
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _verify_user(users: Dict[str, Any], username: str, password: str) -> bool:
    rec = users.get(username)
    if not rec:
        return False
    if "password_hash" in rec and "salt" in rec:
        return _pbkdf2_verify(password, rec["salt"], rec["password_hash"])
    plain = rec.get("password")
    if isinstance(plain, str):
        return plain == password
    return False


@dataclass
class Bid:
    author: str
    amount: float
    ts: float = field(default_factory=time.time)


@dataclass
class AuctionState:
    item_title: str = ""
    starting_price: float = 0.0
    min_increment: float = 1.0
    open_: bool = False
    bids: List[Bid] = field(default_factory=list)
    duration_sec: float = 300.0
    ends_at: Optional[float] = None

    @property
    def current_price(self) -> float:
        if not self.bids:
            return self.starting_price
        return self.bids[-1].amount

    @property
    def leader(self) -> Optional[str]:
        if not self.bids:
            return None
        return self.bids[-1].author

    def to_public_dict(self) -> Dict[str, Any]:
        now = time.time()
        remaining: Optional[float] = None
        if self.open_ and self.ends_at is not None:
            remaining = max(0.0, self.ends_at - now)
        return {
            "item_title": self.item_title,
            "starting_price": self.starting_price,
            "min_increment": self.min_increment,
            "open": self.open_,
            "current_price": self.current_price,
            "leader": self.leader,
            "bid_count": len(self.bids),
            "duration_sec": self.duration_sec,
            "ends_at": self.ends_at,
            "seconds_remaining": remaining,
        }


@dataclass
class ClientConn:
    sock: socket.socket
    addr: Tuple[str, int]
    username: Optional[str] = None
    udp_endpoint: Optional[Tuple[str, int]] = None
    send_lock: threading.Lock = field(default_factory=threading.Lock)


class AuctionServer:
    def __init__(
        self,
        tcp_host: str,
        tcp_port: int,
        udp_bind_host: str,
        udp_port: int,
        users_path: str,
        log_dir: str,
        use_crypto: bool,
    ) -> None:
        self.tcp_host = tcp_host
        self.tcp_port = tcp_port
        self.udp_bind_host = udp_bind_host
        self.udp_port = udp_port
        self.users_path = users_path
        self.log_dir = log_dir
        self.use_crypto = use_crypto
        self.key_material = load_key_material()

        self.users = _load_users(users_path)
        self.state = AuctionState()
        self.state_lock = threading.RLock()
        self.clients: List[ClientConn] = []
        self.clients_lock = threading.Lock()
        self.udp_sock: Optional[socket.socket] = None
        self._stop = threading.Event()
        self._auction_timer: Optional[threading.Timer] = None
        self._timer_lock = threading.Lock()
        self._painel_event_q: "queue.Queue[str]" = queue.Queue(maxsize=500)

    def _painel_event(self, text: str) -> None:
        try:
            self._painel_event_q.put_nowait(text)
        except queue.Full:
            pass

    def _wrap_out(self, obj: Dict[str, Any]) -> str:
        if self.use_crypto:
            return "ENC:" + encrypt_json(obj, self.key_material) + "\n"
        return json.dumps(obj, ensure_ascii=False) + "\n"

    def _unwrap_in(self, line: str) -> Optional[Dict[str, Any]]:
        line = line.strip()
        if not line:
            return None
        if self.use_crypto and line.startswith("ENC:"):
            payload = line[4:]
            data = decrypt_json(payload, self.key_material)
            if not isinstance(data, dict):
                return None
            return data
        try:
            data = json.loads(line)
            return data if isinstance(data, dict) else None
        except json.JSONDecodeError:
            return None

    def _broadcast_tcp(self, message: Dict[str, Any]) -> None:
        raw = self._wrap_out(message)
        data = raw.encode("utf-8")
        with self.clients_lock:
            snapshot = list(self.clients)
        dead: List[ClientConn] = []
        for c in snapshot:
            if c.username is None:
                continue
            try:
                with c.send_lock:
                    c.sock.sendall(data)
            except OSError:
                dead.append(c)
        self._remove_dead(dead)

    def _remove_dead(self, dead: List[ClientConn]) -> None:
        if not dead:
            return
        with self.clients_lock:
            for c in dead:
                if c in self.clients:
                    self.clients.remove(c)
                try:
                    c.sock.close()
                except OSError:
                    pass

    def _cancel_auction_timer(self) -> None:
        with self._timer_lock:
            t = self._auction_timer
            self._auction_timer = None
        if t is not None:
            t.cancel()

    def _schedule_auction_timer(self, seconds: float) -> None:
        self._cancel_auction_timer()
        delay = max(0.1, float(seconds))

        def fire() -> None:
            if self._stop.is_set():
                return
            with self.state_lock:
                still_open = self.state.open_ and bool(self.state.item_title)
            if not still_open:
                return
            self._close_auction_and_persist("timeout")

        with self._timer_lock:
            self._auction_timer = threading.Timer(delay, fire)
            self._auction_timer.daemon = True
            self._auction_timer.start()

    def _udp_broadcast(self, message: Dict[str, Any]) -> None:
        if self.udp_sock is None:
            return
        payload = json.dumps(message, ensure_ascii=False).encode("utf-8")
        endpoints: Set[Tuple[str, int]] = set()
        with self.clients_lock:
            for c in self.clients:
                if c.udp_endpoint:
                    endpoints.add(c.udp_endpoint)
        for host, port in endpoints:
            try:
                self.udp_sock.sendto(payload, (host, port))
            except OSError:
                pass

    def _notify_new_bid(self, bid: Bid) -> None:
        with self.state_lock:
            n_bids = len(self.state.bids)
            cur = self.state.current_price
            leader = self.state.leader
        self._painel_event(
            f"[LANCE] {bid.author} ofereceu {bid.amount:.2f} | "
            f"preço atual do leilão: {cur:.2f} | líder: {leader or '—'} | total de lances: {n_bids}"
        )
        msg = {
            "type": "new_bid",
            "by": bid.author,
            "amount": bid.amount,
            "ts": bid.ts,
        }
        self._broadcast_tcp(msg)
        self._udp_broadcast({"type": "udp_bid", "by": bid.author, "amount": bid.amount})

    def _notify_state(self, target: Optional[ClientConn] = None) -> None:
        with self.state_lock:
            st = self.state.to_public_dict()
            bids = [
                {"author": b.author, "amount": b.amount, "ts": b.ts} for b in self.state.bids
            ]
        body = {"type": "state", "auction": st, "bids": bids}
        raw = self._wrap_out(body).encode("utf-8")
        if target is not None:
            try:
                with target.send_lock:
                    target.sock.sendall(raw)
            except OSError:
                pass
            return
        with self.clients_lock:
            snapshot = list(self.clients)
        dead: List[ClientConn] = []
        for c in snapshot:
            if c.username is None:
                continue
            try:
                with c.send_lock:
                    c.sock.sendall(raw)
            except OSError:
                dead.append(c)
        self._remove_dead(dead)

    def _close_auction_and_persist(self, closed_by: str) -> None:
        with self.state_lock:
            if not self.state.open_ or not self.state.item_title:
                return
            self.state.open_ = False
            winner = self.state.leader
            price = self.state.current_price
            history = [
                {"author": b.author, "amount": b.amount, "ts": b.ts} for b in self.state.bids
            ]
            item_title = self.state.item_title
            starting = self.state.starting_price
            duration_snap = self.state.duration_sec

        os.makedirs(self.log_dir, exist_ok=True)
        safe_item = "".join(ch if ch.isalnum() else "_" for ch in item_title) or "item"
        fname = os.path.join(
            self.log_dir,
            f"leilao_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{safe_item}.json",
        )
        self._cancel_auction_timer()

        record = {
            "closed_at": time.time(),
            "closed_by": closed_by,
            "item_title": item_title,
            "starting_price": starting,
            "duration_sec": duration_snap,
            "winner": winner,
            "final_price": price,
            "bids": history,
        }
        with open(fname, "w", encoding="utf-8") as f:
            json.dump(record, f, ensure_ascii=False, indent=2)

        self._painel_event(
            f"[FIM] Encerrado ({closed_by}). Vencedor: {winner!r} | valor: {price:.2f} | arquivo: {fname}"
        )
        msg = {
            "type": "auction_closed",
            "winner": winner,
            "price": price,
            "log_file": fname,
            "closed_by": closed_by,
        }
        self._broadcast_tcp(msg)
        self._udp_broadcast({"type": "udp_closed", "winner": winner, "price": price})

    def leiloeiro_register_item(
        self, title: str, starting_price: float, min_increment: float, duration_sec: float
    ) -> Tuple[bool, str]:
        """Cadastro de leilão pela interface local do processo servidor (não passa por TCP)."""
        if not isinstance(title, str) or not title.strip():
            return False, "Título do item inválido."
        try:
            sp = float(starting_price)
            mi = float(min_increment)
            dur = float(duration_sec)
        except (TypeError, ValueError):
            return False, "Valores numéricos inválidos."
        if sp < 0 or mi <= 0:
            return False, "Preço inicial ou incremento inválidos."
        if dur < 15.0:
            return False, "Duração mínima: 15 segundos."
        if dur > 86400.0:
            return False, "Duração máxima: 86400 segundos (24 h)."
        now = time.time()
        with self.state_lock:
            self.state = AuctionState(
                item_title=title.strip(),
                starting_price=sp,
                min_increment=mi,
                open_=True,
                bids=[],
                duration_sec=dur,
                ends_at=now + dur,
            )
        self._schedule_auction_timer(dur)
        self._notify_state()
        self._painel_event(
            f"[LEILÃO] Aberto: «{title.strip()}» | inicial {sp:.2f} | incremento mín. {mi:.2f} | duração {dur:.0f}s"
        )
        return True, "Item cadastrado e leilão aberto."

    def leiloeiro_close_auction(self) -> Tuple[bool, str]:
        """Encerramento manual pela interface local do servidor."""
        with self.state_lock:
            if not self.state.open_ or not self.state.item_title:
                return False, "Leilão já encerrado ou não iniciado."
        self._cancel_auction_timer()
        self._close_auction_and_persist("servidor")
        return True, "Leilão encerrado e histórico gravado."

    def _count_logged_in_clients(self) -> int:
        with self.clients_lock:
            return sum(1 for c in self.clients if c.username)

    def _handle_message(self, client: ClientConn, msg: Dict[str, Any]) -> None:
        mtype = msg.get("type")
        if mtype == "login":
            user = msg.get("username")
            pwd = msg.get("password")
            if not isinstance(user, str) or not isinstance(pwd, str):
                self._painel_event(
                    f"[LOGIN] Credenciais mal-formadas de {client.addr[0]}:{client.addr[1]}."
                )
                self._send_error(client, "Credenciais inválidas.")
                return
            if user == "admin":
                self._painel_event(
                    f"[LOGIN] Tentativa bloqueada: '{user}' (admin só na GUI local) "
                    f"de {client.addr[0]}:{client.addr[1]}."
                )
                self._send_error(
                    client,
                    "O leiloeiro opera pela janela do próprio processo servidor. "
                    "Use um usuário comprador (ex.: comprador1).",
                )
                return
            if not self.users:
                self._painel_event("[LOGIN] Arquivo de usuários vazio ou ausente (nenhum login possível).")
                self._send_error(client, "Arquivo de usuários vazio ou ausente.")
                return
            if not _verify_user(self.users, user, pwd):
                self._painel_event(
                    f"[LOGIN] Falha de autenticação para usuário '{user}' "
                    f"a partir de {client.addr[0]}:{client.addr[1]}."
                )
                self._send_error(client, "Falha de autenticação.")
                return
            client.username = user
            self._painel_event(
                f"[CONEXÃO] Comprador '{user}' autenticado e no leilão "
                f"(origem {client.addr[0]}:{client.addr[1]})."
            )
            self._send_ok(client, f"Autenticado como {user}.")
            self._notify_state(target=client)
            return

        if client.username is None:
            self._send_error(client, "Faça login primeiro.")
            return

        if mtype == "udp_subscribe":
            port = msg.get("port")
            if not isinstance(port, int) or port <= 0 or port > 65535:
                self._send_error(client, "Porta UDP inválida.")
                return
            host = client.addr[0]
            if host == "127.0.0.1":
                host = "127.0.0.1"
            client.udp_endpoint = (host, port)
            self._painel_event(
                f"[UDP] Comprador '{client.username}' inscrito em alertas em {host}:{port}."
            )
            self._send_ok(client, f"Inscrito em alertas UDP em {host}:{port}.")
            return

        if mtype == "register_item":
            self._send_error(
                client,
                "Cadastro de itens só pela janela do leiloeiro do servidor (mesmo programa que recebe as conexões).",
            )
            return

        if mtype == "bid":
            amount = msg.get("amount")
            try:
                val = float(amount)
            except (TypeError, ValueError):
                self._send_error(client, "Lance inválido.")
                return
            with self.state_lock:
                if not self.state.open_ or not self.state.item_title:
                    self._send_error(client, "Não há leilão aberto.")
                    return
                min_required = self.state.current_price + self.state.min_increment
                if val < min_required:
                    self._send_error(
                        client,
                        f"Lance deve ser >= {min_required:.2f} "
                        f"(atual {self.state.current_price:.2f} + mín. {self.state.min_increment:.2f}).",
                    )
                    return
                bid = Bid(author=client.username, amount=val)
                self.state.bids.append(bid)
            self._send_ok(client, "Lance aceito.")
            self._notify_new_bid(bid)
            self._notify_state()
            return

        if mtype == "close_auction":
            self._send_error(
                client,
                "Encerramento só pela janela do leiloeiro do servidor (mesmo programa que recebe as conexões).",
            )
            return

        self._send_error(client, f"Comando desconhecido: {mtype}")

    def _send_ok(self, client: ClientConn, text: str) -> None:
        try:
            raw = self._wrap_out({"type": "ok", "message": text})
            with client.send_lock:
                client.sock.sendall(raw.encode("utf-8"))
        except OSError:
            pass

    def _send_error(self, client: ClientConn, text: str) -> None:
        try:
            raw = self._wrap_out({"type": "error", "message": text})
            with client.send_lock:
                client.sock.sendall(raw.encode("utf-8"))
        except OSError:
            pass

    def _client_loop(self, client: ClientConn) -> None:
        buf = b""
        try:
            while not self._stop.is_set():
                chunk = client.sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    try:
                        text = line.decode("utf-8")
                    except UnicodeDecodeError:
                        continue
                    msg = self._unwrap_in(text)
                    if msg is not None:
                        self._handle_message(client, msg)
        except OSError:
            pass
        finally:
            left_user = client.username
            with self.clients_lock:
                if client in self.clients:
                    self.clients.remove(client)
            try:
                client.sock.close()
            except OSError:
                pass
            if left_user:
                self._painel_event(f"[CONEXÃO] Comprador '{left_user}' desconectou.")

    def _udp_listener(self) -> None:
        """Thread UDP: pode receber pings opcionais; o foco é enviar atualizações do servidor."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.udp_bind_host, self.udp_port))
        self.udp_sock = sock
        while not self._stop.is_set():
            try:
                sock.settimeout(0.5)
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                payload = json.loads(data.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            if isinstance(payload, dict) and payload.get("type") == "hello":
                with self.clients_lock:
                    for c in self.clients:
                        if c.addr[0] == addr[0] and c.username:
                            c.udp_endpoint = (addr[0], int(payload.get("listen_port", addr[1])))
                            break

    def run(self) -> None:
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp.bind((self.tcp_host, self.tcp_port))
        tcp.listen()
        tcp.settimeout(0.5)
        print(f"[TCP] ouvindo em {self.tcp_host}:{self.tcp_port}")
        print(f"[UDP] ouvindo em {self.udp_bind_host}:{self.udp_port} (alertas + registro opcional)")

        udp_thread = threading.Thread(target=self._udp_listener, name="udp", daemon=True)
        udp_thread.start()

        try:
            while not self._stop.is_set():
                try:
                    conn, addr = tcp.accept()
                except socket.timeout:
                    continue
                conn.settimeout(None)
                c = ClientConn(sock=conn, addr=addr)
                print(f"[TCP] novo cliente {addr}")
                self._painel_event(f"[TCP] Nova conexão de {addr[0]}:{addr[1]} (aguardando login).")
                with self.clients_lock:
                    self.clients.append(c)
                t = threading.Thread(target=self._client_loop, args=(c,), daemon=True)
                t.start()
        finally:
            self._stop.set()
            tcp.close()
            if self.udp_sock:
                try:
                    self.udp_sock.close()
                except OSError:
                    pass


class LeiloeiroPainel:
    """Janela Tk do leiloeiro: roda no mesmo processo do servidor (cadastro, encerrar, acompanhamento)."""

    def __init__(self, master: tk.Tk, srv: AuctionServer) -> None:
        self.master = master
        self.srv = srv
        master.title("Leilão — painel do servidor (leiloeiro)")
        master.minsize(520, 520)

        frm = ttk.Frame(master, padding=8)
        frm.pack(fill="both", expand=True)

        ttk.Label(
            frm,
            text=f"Rede: TCP {srv.tcp_port} | UDP {srv.udp_port} — compradores usam cliente_leilao.py",
            wraplength=480,
        ).pack(anchor="w")

        self.var_resumo = tk.StringVar(
            value="Ao vivo: aguardando cadastro do item — aqui aparecem preço atual, líder e quantos compradores estão ligados."
        )
        ttk.Label(frm, textvariable=self.var_resumo, wraplength=640).pack(anchor="w", pady=(6, 2))

        box = ttk.LabelFrame(frm, text="Cadastrar / abrir leilão")
        box.pack(fill="x", pady=6)
        g = ttk.Frame(box, padding=4)
        g.pack(fill="x")
        ttk.Label(g, text="Título:").grid(row=0, column=0, sticky="w")
        self.var_title = tk.StringVar(value="Notebook usado")
        ttk.Entry(g, textvariable=self.var_title, width=36).grid(row=0, column=1, sticky="ew")
        ttk.Label(g, text="Preço inicial:").grid(row=1, column=0, sticky="w")
        self.var_start = tk.StringVar(value="100.00")
        ttk.Entry(g, textvariable=self.var_start, width=12).grid(row=1, column=1, sticky="w")
        ttk.Label(g, text="Incremento mín.:").grid(row=2, column=0, sticky="w")
        self.var_inc = tk.StringVar(value="5.00")
        ttk.Entry(g, textvariable=self.var_inc, width=12).grid(row=2, column=1, sticky="w")
        ttk.Label(g, text="Duração (s):").grid(row=3, column=0, sticky="w")
        self.var_dur = tk.StringVar(value="300")
        ttk.Entry(g, textvariable=self.var_dur, width=12).grid(row=3, column=1, sticky="w")
        g.columnconfigure(1, weight=1)

        ttk.Button(box, text="Cadastrar item e abrir leilão", command=self._on_register).pack(fill="x", pady=4)
        ttk.Button(box, text="Encerrar leilão agora", command=self._on_close).pack(fill="x")

        ttk.Label(
            frm,
            text="Registro detalhado: quem conectou, login (sucesso ou falha), lances e encerramento. "
            "A linha “Ao vivo” acima atualiza o melhor lance e o líder continuamente.",
            wraplength=640,
        ).pack(anchor="w", pady=(8, 0))
        self.txt = scrolledtext.ScrolledText(frm, height=16, width=72, state="disabled")
        self.txt.pack(fill="both", expand=True)

        self._log("Painel pronto. Cadastre um item para os compradores conectarem pelo cliente.")
        self.master.after(300, self._poll)

    def _log(self, line: str) -> None:
        self.txt.configure(state="normal")
        self.txt.insert("end", line + "\n")
        self.txt.see("end")
        self.txt.configure(state="disabled")

    def _on_register(self) -> None:
        try:
            sp = float(self.var_start.get().replace(",", "."))
            mi = float(self.var_inc.get().replace(",", "."))
            dur = float(self.var_dur.get().replace(",", "."))
        except ValueError:
            messagebox.showerror("Erro", "Preço, incremento ou duração inválidos.")
            return
        ok, msg = self.srv.leiloeiro_register_item(self.var_title.get().strip(), sp, mi, dur)
        if ok:
            self._log(f"[OK] {msg}")
            messagebox.showinfo("Leilão", msg)
        else:
            messagebox.showerror("Erro", msg)

    def _on_close(self) -> None:
        ok, msg = self.srv.leiloeiro_close_auction()
        if ok:
            self._log(f"[OK] {msg}")
            messagebox.showinfo("Leilão", msg)
        else:
            messagebox.showerror("Erro", msg)

    def _poll(self) -> None:
        if not self.master.winfo_exists():
            return
        try:
            while True:
                try:
                    self._log(self.srv._painel_event_q.get_nowait())
                except queue.Empty:
                    break
            with self.srv.state_lock:
                st = self.srv.state.to_public_dict()
            ncli = self.srv._count_logged_in_clients()
            rem = st.get("seconds_remaining")
            rem_t = f" | restante ~{rem:.0f}s" if isinstance(rem, (int, float)) and st.get("open") else ""
            titulo = str(st.get("item_title") or "(sem item)")[:36]
            self.master.title(f"Leilão — {titulo} | aberto={st.get('open')} | TCP={ncli}{rem_t}")

            item = str(st.get("item_title") or "").strip() or "(nenhum item cadastrado)"
            aberto = bool(st.get("open"))
            price = st.get("current_price")
            leader = st.get("leader")
            nb = st.get("bid_count", 0)
            try:
                price_s = f"{float(price):.2f}"
            except (TypeError, ValueError):
                price_s = str(price)
            leader_s = str(leader) if leader else "—"
            rem_live = ""
            if isinstance(rem, (int, float)) and aberto:
                rem_live = f" | tempo restante ~{rem:.0f} s"
            lig_txt = "comprador ligado" if ncli == 1 else "compradores ligados"
            self.var_resumo.set(
                f"Ao vivo — «{item}» | leilão {'aberto' if aberto else 'fechado'} | "
                f"melhor lance agora: {price_s} (líder: {leader_s}) | {nb} lance(s) | "
                f"{ncli} {lig_txt}{rem_live}"
            )
        except tk.TclError:
            return
        self.master.after(400, self._poll)


def main() -> None:
    ap = argparse.ArgumentParser(description="Servidor de leilão (TCP+UDP, threads).")
    ap.add_argument("--host", default="0.0.0.0", help="Endereço TCP de escuta")
    ap.add_argument("--tcp-port", type=int, default=5500)
    ap.add_argument("--udp-host", default="0.0.0.0", help="Endereço UDP de escuta")
    ap.add_argument("--udp-port", type=int, default=5501)
    ap.add_argument("--usuarios", default="usuarios.json")
    ap.add_argument("--log-dir", default="historico_leiloes")
    ap.add_argument(
        "--cripto",
        action="store_true",
        help="Ativa criptografia de conteúdo (mesma chave em chave_sessao.txt ou AUCTION_KEY).",
    )
    ap.add_argument(
        "--no-gui",
        action="store_true",
        help="Sem janela do leiloeiro (apenas sockets; útil para testes automatizados).",
    )
    args = ap.parse_args()

    srv = AuctionServer(
        tcp_host=args.host,
        tcp_port=args.tcp_port,
        udp_bind_host=args.udp_host,
        udp_port=args.udp_port,
        users_path=args.usuarios,
        log_dir=args.log_dir,
        use_crypto=args.cripto,
    )

    if args.no_gui:
        srv.run()
        return

    th = threading.Thread(target=srv.run, name="auction-tcp-udp", daemon=True)
    th.start()
    time.sleep(0.4)

    root = tk.Tk()
    LeiloeiroPainel(root, srv)

    def on_quit() -> None:
        srv._stop.set()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_quit)
    root.mainloop()


if __name__ == "__main__":
    main()
