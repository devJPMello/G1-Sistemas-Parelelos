#!/usr/bin/env python3
"""
Cliente comprador: conexão TCP, envio de lances e painel em tempo real
(estado do leilão, lances de todos, alertas UDP opcionais).
"""
from __future__ import annotations

import argparse
import json
import queue
import socket
import threading
import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk
from typing import Any, Dict, Optional

from crypto_sessao import encrypt_json, decrypt_json, load_key_material


class AuctionClientApp:
    def __init__(self, master: tk.Tk, host: str, tcp_port: int, udp_server_port: int, use_crypto: bool) -> None:
        self.master = master
        self.host = host
        self.tcp_port = tcp_port
        self.udp_server_port = udp_server_port
        self.use_crypto = use_crypto
        self.key_material = load_key_material()

        self.sock: Optional[socket.socket] = None
        self.recv_thread: Optional[threading.Thread] = None
        self._running = False
        self.in_q: "queue.Queue[str]" = queue.Queue()
        self.udp_sock: Optional[socket.socket] = None
        self.udp_listen_port: int = 0
        self.udp_thread: Optional[threading.Thread] = None
        self._shutdown_complete = False
        self._pending_auth = False
        self._crypto_mismatch_warned = False

        master.title("Cliente comprador — leilão eletrônico")
        frm = ttk.Frame(master, padding=8)
        frm.grid(row=0, column=0, sticky="nsew")
        master.rowconfigure(0, weight=1)
        master.columnconfigure(0, weight=1)

        r = 0
        ttk.Label(frm, text="Servidor (IP ou hostname):").grid(row=r, column=0, sticky="w")
        self.var_host = tk.StringVar(value=host)
        ttk.Entry(frm, textvariable=self.var_host, width=28).grid(row=r, column=1, sticky="ew")
        r += 1

        ttk.Label(frm, text="Porta TCP:").grid(row=r, column=0, sticky="w")
        self.var_tcp = tk.StringVar(value=str(tcp_port))
        ttk.Entry(frm, textvariable=self.var_tcp, width=8).grid(row=r, column=1, sticky="w")
        r += 1

        ttk.Label(frm, text="Usuário (comprador):").grid(row=r, column=0, sticky="w")
        self.var_user = tk.StringVar(value="comprador1")
        ttk.Entry(frm, textvariable=self.var_user, width=20).grid(row=r, column=1, sticky="w")
        r += 1

        ttk.Label(frm, text="Senha:").grid(row=r, column=0, sticky="w")
        self.var_pass = tk.StringVar()
        ttk.Entry(frm, textvariable=self.var_pass, show="*", width=20).grid(row=r, column=1, sticky="w")
        r += 1

        self.btn_connect = ttk.Button(frm, text="Conectar e autenticar", command=self.on_connect)
        self.btn_connect.grid(row=r, column=0, columnspan=2, pady=4, sticky="ew")
        r += 1

        sep = ttk.Separator(frm, orient="horizontal")
        sep.grid(row=r, column=0, columnspan=2, sticky="ew", pady=6)
        r += 1

        ttk.Label(
            frm,
            text="Abaixo: situação atual do leilão e painel com lances de todos os compradores em tempo real.",
            wraplength=520,
        ).grid(row=r, column=0, columnspan=2, sticky="ew")
        r += 1
        self.var_status = tk.StringVar(value="Conecte-se para acompanhar o leilão ao vivo.")
        ttk.Label(frm, textvariable=self.var_status, wraplength=520).grid(
            row=r, column=0, columnspan=2, sticky="ew", pady=(4, 2)
        )
        r += 1
        ttk.Label(frm, text="Painel (tempo real)").grid(row=r, column=0, columnspan=2, sticky="w")
        r += 1
        self.txt_log = scrolledtext.ScrolledText(frm, height=14, width=72, state="disabled")
        self.txt_log.grid(row=r, column=0, columnspan=2, sticky="nsew")
        frm.rowconfigure(r, weight=1)
        r += 1

        ttk.Label(frm, text="Lance (valor):").grid(row=r, column=0, sticky="w")
        self.var_bid = tk.StringVar()
        ttk.Entry(frm, textvariable=self.var_bid, width=12).grid(row=r, column=1, sticky="w")
        self.btn_bid = ttk.Button(frm, text="Enviar lance", command=self.on_bid, state="disabled")
        self.btn_bid.grid(row=r, column=1, sticky="e")
        r += 1

        frm.columnconfigure(1, weight=1)

        self.master.after(120, self._pump_incoming)

    def log(self, text: str) -> None:
        self.txt_log.configure(state="normal")
        self.txt_log.insert("end", text + "\n")
        self.txt_log.see("end")
        self.txt_log.configure(state="disabled")

    def _update_status_bar(self, auc: Dict[str, Any]) -> None:
        rem = auc.get("seconds_remaining")
        if isinstance(rem, (int, float)) and auc.get("open"):
            rem_s = f"{rem:.0f} s"
        else:
            rem_s = "—"
        self.var_status.set(
            f"Item: {auc.get('item_title') or '—'} | "
            f"Preço atual: {auc.get('current_price')} | "
            f"Líder: {auc.get('leader') or '—'} | "
            f"Nº lances: {auc.get('bid_count')} | "
            f"Leilão aberto: {auc.get('open')} | "
            f"Tempo restante: {rem_s}"
        )

    def _wrap(self, obj: Dict[str, Any]) -> str:
        if self.use_crypto:
            return "ENC:" + encrypt_json(obj, self.key_material) + "\n"
        return json.dumps(obj, ensure_ascii=False) + "\n"

    def _unwrap(self, line: str) -> Optional[Dict[str, Any]]:
        line = line.strip()
        if not line:
            return None
        if self.use_crypto and line.startswith("ENC:"):
            data = decrypt_json(line[4:], self.key_material)
            return data if isinstance(data, dict) else None
        try:
            data = json.loads(line)
            return data if isinstance(data, dict) else None
        except json.JSONDecodeError:
            return None

    def _send(self, obj: Dict[str, Any]) -> None:
        if not self.sock:
            messagebox.showwarning("Conexão", "Conecte-se ao servidor antes de usar esta ação.")
            return
        try:
            raw = self._wrap(obj).encode("utf-8")
            self.sock.sendall(raw)
        except OSError as e:
            self.log(f"[ERRO] Falha ao enviar: {e}")
            messagebox.showerror("Rede", f"Falha ao enviar dados ao servidor:\n{e}")

    def _start_udp_listener(self) -> None:
        if self.udp_sock:
            return
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind(("0.0.0.0", 0))
        self.udp_sock = u
        self.udp_listen_port = u.getsockname()[1]

        def loop() -> None:
            assert self.udp_sock is not None
            while self._running:
                try:
                    self.udp_sock.settimeout(0.4)
                    data, _addr = self.udp_sock.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    msg = json.loads(data.decode("utf-8"))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    continue
                if isinstance(msg, dict):
                    self.in_q.put("__UDP__:" + json.dumps(msg, ensure_ascii=False))

        self.udp_thread = threading.Thread(target=loop, daemon=True)
        self.udp_thread.start()

        hello = json.dumps({"type": "hello", "listen_port": self.udp_listen_port}).encode("utf-8")
        try:
            u.sendto(hello, (self.var_host.get().strip(), self.udp_server_port))
        except OSError:
            pass
        self._send({"type": "udp_subscribe", "port": self.udp_listen_port})

    def on_connect(self) -> None:
        if self._running:
            messagebox.showinfo("Info", "Já conectado.")
            return
        if self.var_user.get().strip().lower() == "admin":
            messagebox.showerror(
                "Usuário",
                "O login 'admin' não é usado neste cliente.\n"
                "Use comprador1 … comprador4 (ver usuarios.json). O leiloeiro é a janela do programa servidor.",
            )
            return
        h = self.var_host.get().strip()
        try:
            p = int(self.var_tcp.get().strip())
        except ValueError:
            messagebox.showerror("Erro", "Porta TCP inválida.")
            return
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.connect((h, p))
        except OSError as e:
            messagebox.showerror("Erro", f"Falha na conexão: {e}")
            return

        self.sock = s
        self._running = True
        self._pending_auth = True
        self._crypto_mismatch_warned = False
        self.btn_connect.configure(state="disabled")
        self.btn_bid.configure(state="disabled")

        def recv_loop() -> None:
            assert self.sock is not None
            buf = b""
            while self._running:
                try:
                    chunk = self.sock.recv(4096)
                    if not chunk:
                        self.in_q.put("__DISCONNECT__")
                        break
                    buf += chunk
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        try:
                            self.in_q.put(line.decode("utf-8"))
                        except UnicodeDecodeError:
                            continue
                except OSError:
                    self.in_q.put("__DISCONNECT__")
                    break

        self.recv_thread = threading.Thread(target=recv_loop, daemon=True)
        self.recv_thread.start()

        self._send(
            {
                "type": "login",
                "username": self.var_user.get().strip(),
                "password": self.var_pass.get(),
            }
        )
        self._start_udp_listener()

    def _pump_incoming(self) -> None:
        try:
            while True:
                item = self.in_q.get_nowait()
                if item == "__DISCONNECT__":
                    self.log("Conexão com o servidor encerrada.")
                    self._shutdown_local()
                    break
                if item.startswith("__UDP__:"):
                    payload = item[len("__UDP__:") :]
                    self.log(f"[UDP] {payload}")
                    continue
                msg = self._unwrap(item)
                if msg is None:
                    self._warn_bad_line(item)
                    continue
                self._handle_server_message(msg)
        except queue.Empty:
            pass
        self.master.after(120, self._pump_incoming)

    def _warn_bad_line(self, raw_line: str) -> None:
        s = raw_line.strip()
        if s.startswith("ENC:") and not self.use_crypto:
            if not self._crypto_mismatch_warned:
                self._crypto_mismatch_warned = True
                self.log(
                    "[AVISO] Servidor usa --cripto; este cliente não. "
                    "Feche e inicie com: python cliente_leilao.py --host 127.0.0.1 "
                    "--tcp-port 5500 --udp-server-port 5501 --cripto"
                )
                messagebox.showwarning(
                    "Criptografia",
                    "O servidor foi iniciado com --cripto.\n\n"
                    "Feche este cliente e abra de novo com --cripto, por exemplo:\n"
                    "python cliente_leilao.py --host 127.0.0.1 --tcp-port 5500 "
                    "--udp-server-port 5501 --cripto\n\n"
                    "Ou reinicie o servidor sem --cripto.\n"
                    "A chave deve ser a mesma (chave_sessao.txt ou AUCTION_KEY).",
                )
        elif self.use_crypto and s and not s.startswith("ENC:"):
            if not self._crypto_mismatch_warned:
                self._crypto_mismatch_warned = True
                self.log("[AVISO] Cliente com --cripto recebeu texto claro do servidor.")
                messagebox.showwarning(
                    "Criptografia",
                    "Cliente com --cripto, mas o servidor parece sem --cripto.\n"
                    "Use a mesma opção nos dois lados.",
                )
        else:
            preview = s[:100] + ("..." if len(s) > 100 else "")
            self.log(f"[AVISO] Linha ignorada (não é JSON válido neste modo): {preview}")

    def _enable_trading_buttons(self) -> None:
        try:
            if self.master.winfo_exists():
                self.btn_bid.configure(state="normal")
        except tk.TclError:
            pass

    def _auth_failed_disconnect(self, err_msg: str) -> None:
        self._pending_auth = False
        self._running = False
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock = None
        if self.udp_sock:
            try:
                self.udp_sock.close()
            except OSError:
                pass
        self.udp_sock = None
        try:
            if self.master.winfo_exists():
                self.btn_connect.configure(state="normal")
                self.btn_bid.configure(state="disabled")
        except tk.TclError:
            pass
        messagebox.showerror("Autenticação", err_msg or "Credenciais recusadas pelo servidor.")

    def _handle_server_message(self, msg: Dict[str, Any]) -> None:
        mtype = msg.get("type")
        if mtype == "ok":
            txt = str(msg.get("message", ""))
            if "Lance aceito" in txt or "Autenticado" in txt:
                self.log(f"[OK] {txt}")
            if self._pending_auth:
                self._pending_auth = False
                self._enable_trading_buttons()
        elif mtype == "error":
            self.log(f"[ERRO] {msg.get('message', '')}")
            if self._pending_auth:
                self._auth_failed_disconnect(str(msg.get("message", "")))
        elif mtype == "state":
            raw_auc = msg.get("auction")
            auc: Dict[str, Any] = raw_auc if isinstance(raw_auc, dict) else {}
            self._update_status_bar(auc)
            bids = msg.get("bids", [])
            rem = auc.get("seconds_remaining")
            rem_s = f" | tempo ~{rem:.0f}s" if isinstance(rem, (int, float)) and auc.get("open") else ""
            self.log(
                f"[ESTADO] item={auc.get('item_title')} aberto={auc.get('open')} "
                f"preço_atual={auc.get('current_price')} líder={auc.get('leader')} "
                f"lances={auc.get('bid_count')}{rem_s}"
            )
            if isinstance(bids, list) and bids:
                tail = bids[-12:]
                self.log(
                    "  Últimos lances: "
                    + " | ".join(f"{b.get('author')}:{b.get('amount')}" for b in tail if isinstance(b, dict))
                )
            if self._pending_auth:
                self._pending_auth = False
                self._enable_trading_buttons()
        elif mtype == "new_bid":
            by = msg.get("by")
            amt = msg.get("amount")
            self.log(f"[LANCE] {by} ofereceu {amt}")
            self.var_status.set(
                f"Último lance na rede: {by} → {amt} | "
                "Detalhes completos no próximo [ESTADO] ou na barra após atualização."
            )
        elif mtype == "auction_closed":
            self.log(
                f"[FIM] Vencedor={msg.get('winner')} valor={msg.get('price')} "
                f"(motivo: {msg.get('closed_by', '')}) arquivo={msg.get('log_file')}"
            )
            messagebox.showinfo(
                "Leilão encerrado",
                f"Vencedor: {msg.get('winner')}\nValor: {msg.get('price')}\n\n"
                f"Histórico completo no servidor.\nArquivo: {msg.get('log_file')}",
            )
            self.master.after(200, self._fechar_apos_leilao_encerrado)
        else:
            self.log(f"[MSG] {msg}")

    def on_bid(self) -> None:
        if self._pending_auth:
            messagebox.showinfo("Aguarde", "Aguarde a autenticação terminar (botão de lance será liberado).")
            return
        try:
            val = float(self.var_bid.get().replace(",", "."))
        except ValueError:
            messagebox.showerror("Erro", "Valor de lance inválido.")
            return
        self._send({"type": "bid", "amount": val})

    def _fechar_apos_leilao_encerrado(self) -> None:
        if self._shutdown_complete:
            return
        self._shutdown_local()
        try:
            if self.master.winfo_exists():
                self.master.destroy()
        except tk.TclError:
            pass

    def _shutdown_local(self) -> None:
        if self._shutdown_complete:
            return
        self._pending_auth = False
        self._crypto_mismatch_warned = False
        self._running = False
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock = None
        if self.udp_sock:
            try:
                self.udp_sock.close()
            except OSError:
                pass
        self.udp_sock = None
        try:
            if self.master.winfo_exists():
                self.btn_connect.configure(state="normal")
                self.btn_bid.configure(state="disabled")
        except tk.TclError:
            pass
        self._shutdown_complete = True


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Cliente comprador: lances + painel em tempo real (estado, lances de todos, alertas UDP)."
    )
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--tcp-port", type=int, default=5500)
    ap.add_argument("--udp-server-port", type=int, default=5501, help="Porta UDP do servidor (alertas).")
    ap.add_argument("--cripto", action="store_true", help="Mesma opção do servidor (chave_sessao.txt).")
    args = ap.parse_args()

    root = tk.Tk()
    app = AuctionClientApp(root, args.host, args.tcp_port, args.udp_server_port, args.cripto)

    def on_quit() -> None:
        app._shutdown_local()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_quit)
    root.minsize(640, 520)
    root.mainloop()
    app._shutdown_local()


if __name__ == "__main__":
    main()
