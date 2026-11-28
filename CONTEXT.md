How does the VNC protocol work? Is it open? Could I reimplement it, creating something like a VNC2 that is more secure, faster and smoother for today, while giving 100% support to the old one?

Andréa, let me tell you something: **yes, it is perfectly feasible to build a successor to VNC while keeping compatibility with the old clients and servers.** And I think there is a very interesting technical opportunity in it.

I would tentatively call it **VNC2**: a modern remote access protocol with native encryption, low latency, smart compression, multi-monitor support and backward compatibility with the VNC ecosystem.

But there is an important distinction: there would be no need to reinvent everything. VNC already has a relatively simple architecture, and we can reuse a good part of it.

## **1. How does the VNC protocol work?**

VNC stands for _Virtual Network Computing_. It lets you view and remotely control the graphical interface of another computer.

Its architecture uses three components:

**VNC Viewer**

Client: receives the image and sends commands

RFB protocol

TCP / usually port 5900

**VNC Server**

Server: captures the screen and executes the commands

The protocol used is called **RFB (Remote Framebuffer Protocol)**.

The basic flow is:

1. The client connects to the server.
2. The two negotiate the protocol version and authentication.
3. The server reports the resolution and pixel format.
4. The server sends screen updates.
5. The client sends keyboard and mouse events.
6. The server executes the commands and sends new updates.

The key insight is that the server does not necessarily transmit a continuous video of the screen. It can transmit only the regions that changed.

This greatly reduces traffic.

## **2. Is VNC open? Can I reimplement it?**

**Yes. The RFB protocol is publicly documented and can be implemented by third parties.**

The official specification is RFC 6143, published in March 2011.

References:

- [RFC 6143: The Remote Framebuffer Protocol](https://www.rfc-editor.org/info/rfc6143/?utm_source=chatgpt.com).
- [IANA: official registry of RFB extensions](https://www.iana.org/assignments/rfb?utm_source=chatgpt.com).
- [RFB specification repository](https://github.com/rfbproto/rfbproto/blob/master/rfbproto.rst?utm_source=chatgpt.com).

You can develop your own implementation, including your own server and client.

There is a legal caveat: the protocol being open does not mean that every implementation, trademark, library and third-party extension has a free license. It is important to check the license of each component and avoid misusing registered trademarks.

### **An important limitation of the old protocol**

RFB 3.8 has limitations that justify a new architecture:

| Feature                         | Traditional VNC          |
| ------------------------------- | ------------------------ |
| Communication                   | TCP                      |
| Screen updates                  | Modified rectangles      |
| Compression                     | Zlib, ZRLE, Hextile etc. |
| Classic authentication          | DES                      |
| Mandatory native encryption     | No                       |
| Audio                           | Not standardized         |
| Optimized video                 | No                       |
| Multiple monitors               | Depends on extensions    |
| Adaptive streaming              | Limited                  |

RFC 6143 itself warns that classic VNC authentication is cryptographically weak and does not protect traffic against interception or tampering.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://www.rfc-editor.org&sz=32)

RFC Editor+1

This is an opportunity to build something truly better.

## **3. How I would design VNC2**

I would not simply make a faster version of RFB.

I would create a hybrid architecture:

- **RFB Legacy:** compatibility with VNC 3.3, 3.7 and 3.8.
- **VNC2 Native:** modern protocol, with its own transport and encoding.
- **Gateway:** translates communication between the two worlds.

## **VNC2 Architecture**

**Legacy Viewer**

RFB 3.3 / 3.7 / 3.8

**VNC2 Viewer**

Native protocol

**VNC2 Connection Gateway**

Negotiation, authentication and compatibility

**VNC2 Core**

Security Engine

Capture Engine

Encoding Engine

Transport Engine

Input Engine

Media Engine

**Operating system**

Windows / Linux / macOS

The main point is that the capture, encoding and transport machinery would be independent of the protocol in use.

That way you would not need to maintain two different servers.

## **4. What I would change to make it superior**

This is where the project starts to get interesting.

### **A. Transport: drop the exclusive dependency on TCP**

I would use:

- **QUIC:** modern transport over UDP, with encryption and independent streams.
- **TCP + TLS 1.3:** fallback for restrictive networks.
- **WebRTC:** optional for P2P connections, especially when the client runs in a browser.

This makes it possible to work with connections of different quality without being locked into a single technology.

### **B. Smart image encoding**

I would not use just one compression technique.

VNC2 could automatically pick the best mechanism:

| Situation               | Encoding                          |
| ----------------------- | --------------------------------- |
| Text and spreadsheets   | Lossless tiles                    |
| Windows and menus       | Delta encoding                    |
| Moving windows          | Optimized CopyRect                |
| Videos                  | H.264 / AV1                       |
| Games and animations    | Low-latency video codec           |
| Static images           | AVIF or WebP, depending on performance |

The idea is to identify the screen content and decide how to transmit each region.

For example: a SAP screen with tables, fields and text does not need to be transmitted as video. A video played remotely, on the other hand, deserves different handling.

### **C. Native security**

I would set the following requirements:

- Mandatory TLS 1.3 on TCP transport.
- Native encryption in QUIC.
- Certificate-based authentication.
- Device pairing.
- Optional multi-factor authentication.
- Replay protection.
- Key rotation.
- Session and permission control.
- Audit logs.
- Revocation of authorized devices.

No more relying on an eight-character password and DES.

### **D. Modern features**

[Swiftpro for remote desktop software](https://images.openai.com/static-rsc-4/gguEI_bxWy1IVI3ra_bygCaio4JZvFe_Igj5LPydo1S7XPLwu7P6i_XgoRAAXTkjzPqdfKbx3hEZVEFNSLio8aZEOPe94GJlSHKU2fNSY8DIBAtRG2iVw_gM_BavOgnMkiWj3th2AUDkkg-ntYrlK6k8YC-maI_y9ThC70xC2XU?purpose=inline)

**Multi-monitor**

Multiple monitors, with independent resolutions and scaling.

[The delivered user experience of thin clients, the good, the bad and the ugly | GO-EUC](https://images.openai.com/static-rsc-4/K-9pH9UZc9UxhJDyg-L76jXUGK0DaRegHcBfegYDfY1GjvYX_9gznwVZkh1NJ8zmO16R0253R7JZjwheZ7Ony_6MBALyEz1WfuIesBG8lzYE23mGiKTfwZ8bI-TL_CIc-f4t_4wdoSmgRDPZIBaX9437uIXMD-w0kXZGp6sXIgY?purpose=inline)

**60/120 FPS**

Smooth updates, adapting to network capacity.

[ToDesk远程桌面软件-免费安全流畅的远程连接电脑手机](https://images.openai.com/static-rsc-4/xJtyxvJ-57oDkPm0_qcG0M_9DieeiZlgNofLAlItHYL9iZxZDcnVoU6XNJ3nj8cnjqp2kLNTf9oKxAZIP-S3w7QBmuvW6xB6Qa3a_RI7H5D_KC5F1sRqjCI-rZsp8UApfdhWjadoBT2ga4ypNAy_WEbGhgpggcp1dihejlmk-O8?purpose=inline)

**File transfer**

Files, clipboard and synchronization.

[AnyViewer | Seamless Cross-Platform Remote Access](https://images.openai.com/static-rsc-4/N7l49l9UTOKOLjW0YO2MqLmEo-ZDqv4PpdhVIKPAUd73tM9m2ybUv5SKX81IIMkTeZx4-ltbKWc-LXFYn_uMlTRG9lV21yL_hJNGKbgdQcv6oPFkNfW-1MAtu2fx12C8oqpJoo01IW07stIFXEPgphNwViUs6pQA_MCSw7XBxlc?purpose=inline)

**Cross-platform**

Windows, Linux, macOS, Android and Web.

## **5. How to guarantee compatibility with the old VNC?**

Here we need to be quite rigorous.

I would split compatibility into three levels:

| Scenario                  | Desired outcome       |
| ------------------------- | --------------------- |
| VNC2 Viewer → old VNC     | Connect using RFB     |
| VNC2 Server → old VNC     | Offer RFB 3.8         |
| VNC2 Viewer → VNC2 Server | Use native protocol   |

This would let VNC2 work with TightVNC, TigerVNC, RealVNC and other clients compatible with the implemented RFB features.

**One caveat:** we cannot promise 100% compatibility with every existing implementation without testing their proprietary extensions, authentication methods, formats and quirks. The goal can be 100% compatibility with the RFB 3.8 specification plus an explicit interoperability matrix with the main products.

## **6. Which technology would I use?**

Considering a high-performance architecture, my choice would be:

| Component         | Technology         |
| ----------------- | ------------------ |
| Protocol core     | Rust               |
| Server            | Rust               |
| Desktop client    | Rust + Tauri       |
| Interface         | React + TypeScript |
| Transport         | QUIC + TCP/TLS     |
| Cryptography      | Rustls             |
| Compression       | Zstandard          |
| Video             | H.264 / AV1        |
| P2P communication | WebRTC             |
| Web client        | WebAssembly        |

Rust would be especially interesting for the core because it offers memory control, concurrency and performance without depending on a garbage-collected runtime.

## **7. Development roadmap**

I would split the project into six stages:

1. **VNC2 Core**

   Implement RFB 3.8, parser, handshake, server and client. Build the interoperability tests.

2. **VNC2 Security**

   TLS 1.3, modern authentication, certificates and session management.

3. **VNC2 Transport**

   Implement QUIC, TCP fallback and automatic reconnection.

4. **VNC2 Graphics**

   Optimized capture, incremental transmission, codecs and quality adaptation.

5. **VNC2 Desktop**

   Windows/Linux/macOS client, multiple monitors, audio and file transfer.

6. **VNC2 Ecosystem**

   Web client, Android, centralized management and remote connection infrastructure.

## **8. My vision: not just another VNC**

I would think about building a technology that could compete with solutions such as:

- RustDesk.
- AnyDesk.
- TeamViewer.
- TigerVNC.

But with a differentiator: **compatibility with the existing VNC ecosystem and an entirely modern architecture.**

## **9. Three important decisions to get started**

I want to settle three characteristics before we design the VNC2 technical specification.

**1. Compatibility**

Server and client compatible with old VNC

Only the VNC2 client connects to old servers

Only the VNC2 server accepts old clients

**2. Communication architecture**

Hybrid: QUIC + TCP/TLS + P2P

QUIC as the main transport

TCP/TLS as the main transport

**3. Project ambition**

Complete platform to compete with AnyDesk and RustDesk

New protocol and reference implementation

Lightweight, extremely fast VNC replacement

Define the VNC2 architecture&#x20;

My preference would be **compatibility in both directions, hybrid architecture and a complete platform**.

I would like to see this project born with its own specification, public documentation, a versioned protocol and an implementation in Rust. That way it would not be just a VNC fork: it would be a real evolution of the technology.

Let's design VNC2 with these decisions: compatibility: client; transport architecture: hybrid; scope: light. Write up the technical architecture and the initial specification.

# **VNC2: technical architecture and initial specification**

Project started

Version 0.1 (draft)

Rust

My proposal is to develop VNC2 as a lightweight, high-performance remote client compatible with the existing VNC ecosystem.

One important decision: **we will not create a new remote server or a mandatory infrastructure service.** VNC2 will initially be a client that connects both to traditional VNC servers and to servers that may offer VNC2 extensions in the future.

This greatly reduces the scope and makes it possible to deliver value faster.

## **1. Product definition**

# **VNC2**

Modern Remote Desktop Client

[RustDesk：开源电脑远程控制软件-CSDN博客](https://images.openai.com/static-rsc-4/d_x7UVunT3J7Unfu6Mf4ARjFWlUjF8LdgXYDp5hkBENbfKefHGYxCT8fAX6phj7ps6zcR2Oeotx-O6coIzZFCqPyAwBLP3am8WbV1fghiWecJqiUeNAd_41RPt1_7RpNWiwGlyUoNpmcNPuP982iD_UlmS72pQIIZPrDj34RG0o?purpose=inline)

[blog.csdn.net](https://blog.csdn.net/qq_25601345/article/details/147920448?utm_source=chatgpt.com)

**Goal**

Develop a remote access client with low latency, reduced resource usage, modern security and compatibility with traditional VNC servers.

**Project principles**

- Compatibility before innovation.
- Security without compromising interoperability.
- Low CPU and memory usage.
- Smooth rendering.
- Modular, extensible architecture.
- No mandatory cloud dependency.

### **Consolidated decisions**

| Decision               | Definition                    |
| ---------------------- | ----------------------------- |
| Compatibility          | Old and modern VNC client     |
| Transport              | QUIC + TCP/TLS + optional P2P |
| Product                | Lightweight client            |
| Main language          | Rust                          |
| Interface              | Native desktop                |
| Legacy protocol        | RFB 3.3 / 3.7 / 3.8           |
| Modern protocol        | VNC2 Native, future           |
| Central infrastructure | Not mandatory                 |

## **2. Overall architecture**

The architecture will be split into four independent layers.

**VNC2 Desktop**

Interface, connection management, settings and remote viewing

**Presentation Engine**

Rendering, framebuffer, incremental updates, cursor and keyboard/mouse input

**Protocol Engine**

RFB Client, VNC2 Native Client, handshake, authentication and feature negotiation

**Transport Engine**

TCP, TLS 1.3, QUIC, packet management and reconnection

**Remote network**

VNC Server / future VNC2 Server / compatible gateway

The advantage of this architecture is that the graphics engine does not need to know the communication details of RFB or QUIC.

The protocol delivers framebuffer updates. The graphics engine decides how to display them.

## **3. Compatibility with traditional VNC**

This will be the first major feature of the product.

VNC2 will be able to automatically identify the protocol offered by the server and negotiate the best available option.

### **Connection flow**

\#chatgpt-mermaid-\_r_23c\_{font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,"Segoe UI",Helvetica,"Apple Color Emoji",Arial,sans-serif,"Segoe UI Emoji","Segoe UI Symbol";font-size:16px;fill:rgb(237, 237, 237);}@keyframes edge-animation-frame{from{stroke-dashoffset:0;}}@keyframes dash{to{stroke-dashoffset:0;}}#chatgpt-mermaid-\_r_23c\_ .edge-animation-slow{stroke-dasharray:9,5!important;stroke-dashoffset:900;animation:dash 50s linear infinite;stroke-linecap:round;}#chatgpt-mermaid-\_r_23c\_ .edge-animation-fast{stroke-dasharray:9,5!important;stroke-dashoffset:900;animation:dash 20s linear infinite;stroke-linecap:round;}#chatgpt-mermaid-\_r_23c\_ .error-icon{fill:rgb(48, 48, 48);}#chatgpt-mermaid-\_r_23c\_ .error-text{fill:rgb(237, 237, 237);stroke:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_23c\_ .edge-thickness-normal{stroke-width:1px;}#chatgpt-mermaid-\_r_23c\_ .edge-thickness-thick{stroke-width:3.5px;}#chatgpt-mermaid-\_r_23c\_ .edge-pattern-solid{stroke-dasharray:0;}#chatgpt-mermaid-\_r_23c\_ .edge-thickness-invisible{stroke-width:0;fill:none;}#chatgpt-mermaid-\_r_23c\_ .edge-pattern-dashed{stroke-dasharray:3;}#chatgpt-mermaid-\_r_23c\_ .edge-pattern-dotted{stroke-dasharray:2;}#chatgpt-mermaid-\_r_23c\_ .marker{fill:rgb(175, 175, 175);stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_23c\_ .marker.cross{stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_23c\_ svg{font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,"Segoe UI",Helvetica,"Apple Color Emoji",Arial,sans-serif,"Segoe UI Emoji","Segoe UI Symbol";font-size:16px;}#chatgpt-mermaid-\_r_23c\_ p{margin:0;}#chatgpt-mermaid-\_r_23c\_ .label{font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,"Segoe UI",Helvetica,"Apple Color Emoji",Arial,sans-serif,"Segoe UI Emoji","Segoe UI Symbol";color:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_23c\_ .cluster-label text{fill:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_23c\_ .cluster-label span{color:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_23c\_ .cluster-label span p{background-color:transparent;}#chatgpt-mermaid-\_r_23c\_ .label text,#chatgpt-mermaid-\_r_23c\_ span{fill:rgb(237, 237, 237);color:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_23c\_ .node rect,#chatgpt-mermaid-\_r_23c\_ .node circle,#chatgpt-mermaid-\_r_23c\_ .node ellipse,#chatgpt-mermaid-\_r_23c\_ .node polygon,#chatgpt-mermaid-\_r_23c\_ .node path{fill:rgb(9, 23, 44);stroke:rgb(31, 78, 148);stroke-width:1px;}#chatgpt-mermaid-\_r_23c\_ .rough-node .label text,#chatgpt-mermaid-\_r_23c\_ .node .label text,#chatgpt-mermaid-\_r_23c\_ .image-shape .label,#chatgpt-mermaid-\_r_23c\_ .icon-shape .label{text-anchor:middle;}#chatgpt-mermaid-\_r_23c\_ .node .katex path{fill:#000;stroke:#000;stroke-width:1px;}#chatgpt-mermaid-\_r_23c\_ .rough-node .label,#chatgpt-mermaid-\_r_23c\_ .node .label,#chatgpt-mermaid-\_r_23c\_ .image-shape .label,#chatgpt-mermaid-\_r_23c\_ .icon-shape .label{text-align:center;}#chatgpt-mermaid-\_r_23c\_ .node.clickable{cursor:pointer;}#chatgpt-mermaid-\_r_23c\_ .root .anchor path{fill:rgb(175, 175, 175)!important;stroke-width:0;stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_23c\_ .arrowheadPath{fill:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_23c\_ .edgePath .path{stroke:rgb(175, 175, 175);stroke-width:1px;}#chatgpt-mermaid-\_r_23c\_ .flowchart-link{stroke:rgb(175, 175, 175);fill:none;}#chatgpt-mermaid-\_r_23c\_ .edgeLabel{background-color:rgb(0, 0, 0);text-align:center;}#chatgpt-mermaid-\_r_23c\_ .edgeLabel p{background-color:rgb(0, 0, 0);}#chatgpt-mermaid-\_r_23c\_ .edgeLabel rect{opacity:0.5;background-color:rgb(0, 0, 0);fill:rgb(0, 0, 0);}#chatgpt-mermaid-\_r_23c\_ .labelBkg{background-color:rgba(0, 0, 0, 0.5);}#chatgpt-mermaid-\_r_23c\_ .cluster rect{fill:rgb(48, 48, 48);stroke:rgba(255, 255, 255, 0.15);stroke-width:1px;}#chatgpt-mermaid-\_r_23c\_ .cluster text{fill:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_23c\_ .cluster span{color:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_23c\_ div.mermaidTooltip{position:absolute;text-align:center;max-width:200px;padding:2px;font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,"Segoe UI",Helvetica,"Apple Color Emoji",Arial,sans-serif,"Segoe UI Emoji","Segoe UI Symbol";font-size:12px;background:rgb(48, 48, 48);border:1px solid rgba(255, 255, 255, 0.15);border-radius:2px;pointer-events:none;z-index:100;}#chatgpt-mermaid-\_r_23c\_ .flowchartTitleText{text-anchor:middle;font-size:18px;fill:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_23c\_ rect.text{fill:none;stroke-width:0;}#chatgpt-mermaid-\_r_23c\_ .icon-shape,#chatgpt-mermaid-\_r_23c\_ .image-shape{background-color:rgb(0, 0, 0);text-align:center;}#chatgpt-mermaid-\_r_23c\_ .icon-shape p,#chatgpt-mermaid-\_r_23c\_ .image-shape p{background-color:rgb(0, 0, 0);padding:2px;}#chatgpt-mermaid-\_r_23c\_ .icon-shape .label rect,#chatgpt-mermaid-\_r_23c\_ .image-shape .label rect{opacity:0.5;background-color:rgb(0, 0, 0);fill:rgb(0, 0, 0);}#chatgpt-mermaid-\_r_23c\_ .label-icon{display:inline-block;height:1em;overflow:visible;vertical-align:-0.125em;}#chatgpt-mermaid-\_r_23c\_ .node .label-icon path{fill:currentColor;stroke:revert;stroke-width:revert;}#chatgpt-mermaid-\_r_23c\_ .node .neo-node{stroke:rgb(31, 78, 148);}#chatgpt-mermaid-\_r_23c\_ [data-look="neo"].node rect,#chatgpt-mermaid-\_r_23c\_ [data-look="neo"].cluster rect,#chatgpt-mermaid-\_r_23c\_ [data-look="neo"].node polygon{stroke:url(#chatgpt-mermaid-\_r_23c\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_23c\_ [data-look="neo"].swimlane.cluster rect{filter:none;}#chatgpt-mermaid-\_r_23c\_ [data-look="neo"].node path{stroke:url(#chatgpt-mermaid-\_r_23c\_-gradient);stroke-width:1px;}#chatgpt-mermaid-\_r_23c\_ [data-look="neo"].node .outer-path{filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_23c\_ [data-look="neo"].node .neo-line path{stroke:rgb(31, 78, 148);filter:none;}#chatgpt-mermaid-\_r_23c\_ [data-look="neo"].node circle{stroke:url(#chatgpt-mermaid-\_r_23c\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_23c\_ [data-look="neo"].node circle .state-start{fill:#000000;}#chatgpt-mermaid-\_r_23c\_ [data-look="neo"].icon-shape .icon{fill:url(#chatgpt-mermaid-\_r_23c\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_23c\_ [data-look="neo"].icon-shape .icon-neo path{stroke:url(#chatgpt-mermaid-\_r_23c\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_23c\_ .node text{font-size:14px;font-weight:600;letter-spacing:normal;fill:rgb(153, 206, 255);}#chatgpt-mermaid-\_r_23c\_ .edgeLabels text{font-size:13px;font-weight:600;letter-spacing:-0.08px;fill:rgb(153, 206, 255);}#chatgpt-mermaid-\_r_23c\_ .node tspan[font-weight="normal"],#chatgpt-mermaid-\_r_23c\_ .edgeLabels tspan[font-weight="normal"]{font-weight:600;}#chatgpt-mermaid-\_r_23c\_ .edgeLabel .label rect{opacity:1;rx:13px;ry:13px;fill:rgb(0, 14, 26);stroke:rgb(26, 62, 95);stroke-width:1px;}#chatgpt-mermaid-\_r_23c\_ .node rect,#chatgpt-mermaid-\_r_23c\_ .node circle,#chatgpt-mermaid-\_r_23c\_ .node ellipse,#chatgpt-mermaid-\_r_23c\_ .node polygon,#chatgpt-mermaid-\_r_23c\_ .node path{fill:rgb(0, 40, 77);stroke:rgba(255, 255, 255, 0.1);stroke-width:1px;}#chatgpt-mermaid-\_r_23c\_ .node rect{rx:16px;ry:16px;}#chatgpt-mermaid-\_r_23c\_ .mermaid-decision .label-container{fill:rgb(0, 14, 26);stroke:rgb(26, 62, 95);stroke-dasharray:2,2;}#chatgpt-mermaid-\_r_23c\_ .edgePaths .flowchart-link{stroke:rgb(175, 175, 175);stroke-width:1px;stroke-linecap:round;stroke-linejoin:round;}#chatgpt-mermaid-\_r_23c\_ .marker{fill:rgb(175, 175, 175);stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_23c\_ :root{--mermaid-font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,"Segoe UI",Helvetica,"Apple Color Emoji",Arial,sans-serif,"Segoe UI Emoji","Segoe UI Symbol";}User enters IP and portVNC2 starts connectionReceives RFB bannerVersion recognized?Handshake RFB 3.3Handshake RFB 3.7Handshake RFB 3.8VNC2 negotiationConservative compatibilityAuthentication negotiationQUIC or TCP/TLSServerInitFramebuffer and eventsRendering3.33.73.8Future native protocolUnknown

The client must correctly implement the handshake differences between RFB 3.3, 3.7 and 3.8.

We must not invent an RFB 3.9 version. RFC 6143 itself explains that unknown versions may be interpreted as 3.3 and recommends using negotiable extensions to evolve the protocol.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://www.rfc-editor.org&sz=32)

RFC Editor+1

### **Supported encodings**

I would implement initially:

| Encoding               | Purpose                                         | Priority   |
| ---------------------- | ----------------------------------------------- | ---------- |
| Raw                    | Universal compatibility                         | P0         |
| CopyRect               | Reuse of screen regions                         | P0         |
| Hextile                | Block-based compression                         | P0         |
| ZRLE                   | Efficient compression                           | P0         |
| Tight                  | Better compression on compatible implementations | P1        |
| Cursor pseudo-encoding | Independent cursor                              | P1         |
| DesktopSize            | Resolution change                               | P1         |
| ExtendedDesktopSize    | Monitor layout                                  | P2         |

Priority P0 is the initial set needed for a working client. P1 and P2 come after the core stabilizes.

**Important:** the client must not advertise support for an encoding or pseudo-encoding before fully implementing its handling. This avoids silent incompatibilities.

## **4. Hybrid transport architecture**

This is one of the most important decisions.

We should not try to use QUIC to connect directly to old VNC servers. They do not speak QUIC.

The transport will be selected according to the capability of the destination.

## **Transport Engine**

**RFB Legacy**

TCP

Connections to TightVNC, TigerVNC and other traditional servers.

**VNC2 Native**

QUIC / UDP

Connections to future servers that implement the VNC2 protocol.

**Fallback**

TCP + TLS 1.3

Alternative modern transport when QUIC is blocked, provided the server supports TLS.

### **Why QUIC?**

QUIC offers:

- Independent streams.
- Built-in encryption.
- Congestion control.
- Loss recovery.
- Connection migration across networks.

This is especially interesting when the user switches from Wi-Fi to another network without wanting to lose the session.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://www.rfc-editor.org&sz=32)

RFC Editor+1

For VNC2, I would use:

- Control stream.
- Input stream (mouse and keyboard).
- Graphics update stream.
- Metadata stream.

An engineering note: QUIC does not automatically guarantee lower latency than TCP. The advantage lies mainly in multiplexing, connection establishment, migration and loss isolation between streams. We will need to measure.

### **What about the security of old servers?**

We need to be transparent here.

The VNC2 client cannot automatically add encryption to a traditional RFB connection without some compatible mechanism on the server or an intermediate tunnel.

That is why, for old servers, we will offer:

1. Direct RFB connection, with a security warning.
2. RFB wrapped in an SSH tunnel.
3. RFB over a VPN.
4. TLS when the server has compatible support.

The direct connection will not be presented as secure just because the client is modern.

## **5. Graphics engine: where we gain performance**

This is probably the most important component for the user experience.

I would avoid turning everything into video.

VNC2 should work with an incremental framebuffer, taking advantage of the best the protocol already offers.

### **Graphics pipeline**

\#chatgpt-mermaid-\_r_23p\_{font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,"Segoe UI",Helvetica,"Apple Color Emoji",Arial,sans-serif,"Segoe UI Emoji","Segoe UI Symbol";font-size:16px;fill:rgb(237, 237, 237);}@keyframes edge-animation-frame{from{stroke-dashoffset:0;}}@keyframes dash{to{stroke-dashoffset:0;}}#chatgpt-mermaid-\_r_23p\_ .edge-animation-slow{stroke-dasharray:9,5!important;stroke-dashoffset:900;animation:dash 50s linear infinite;stroke-linecap:round;}#chatgpt-mermaid-\_r_23p\_ .edge-animation-fast{stroke-dasharray:9,5!important;stroke-dashoffset:900;animation:dash 20s linear infinite;stroke-linecap:round;}#chatgpt-mermaid-\_r_23p\_ .error-icon{fill:rgb(48, 48, 48);}#chatgpt-mermaid-\_r_23p\_ .error-text{fill:rgb(237, 237, 237);stroke:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_23p\_ .edge-thickness-normal{stroke-width:1px;}#chatgpt-mermaid-\_r_23p\_ .edge-thickness-thick{stroke-width:3.5px;}#chatgpt-mermaid-\_r_23p\_ .edge-pattern-solid{stroke-dasharray:0;}#chatgpt-mermaid-\_r_23p\_ .edge-thickness-invisible{stroke-width:0;fill:none;}#chatgpt-mermaid-\_r_23p\_ .edge-pattern-dashed{stroke-dasharray:3;}#chatgpt-mermaid-\_r_23p\_ .edge-pattern-dotted{stroke-dasharray:2;}#chatgpt-mermaid-\_r_23p\_ .marker{fill:rgb(175, 175, 175);stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_23p\_ .marker.cross{stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_23p\_ svg{font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,"Segoe UI",Helvetica,"Apple Color Emoji",Arial,sans-serif,"Segoe UI Emoji","Segoe UI Symbol";font-size:16px;}#chatgpt-mermaid-\_r_23p\_ p{margin:0;}#chatgpt-mermaid-\_r_23p\_ .label{font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,"Segoe UI",Helvetica,"Apple Color Emoji",Arial,sans-serif,"Segoe UI Emoji","Segoe UI Symbol";color:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_23p\_ .cluster-label text{fill:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_23p\_ .cluster-label span{color:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_23p\_ .cluster-label span p{background-color:transparent;}#chatgpt-mermaid-\_r_23p\_ .label text,#chatgpt-mermaid-\_r_23p\_ span{fill:rgb(237, 237, 237);color:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_23p\_ .node rect,#chatgpt-mermaid-\_r_23p\_ .node circle,#chatgpt-mermaid-\_r_23p\_ .node ellipse,#chatgpt-mermaid-\_r_23p\_ .node polygon,#chatgpt-mermaid-\_r_23p\_ .node path{fill:rgb(9, 23, 44);stroke:rgb(31, 78, 148);stroke-width:1px;}#chatgpt-mermaid-\_r_23p\_ .rough-node .label text,#chatgpt-mermaid-\_r_23p\_ .node .label text,#chatgpt-mermaid-\_r_23p\_ .image-shape .label,#chatgpt-mermaid-\_r_23p\_ .icon-shape .label{text-anchor:middle;}#chatgpt-mermaid-\_r_23p\_ .node .katex path{fill:#000;stroke:#000;stroke-width:1px;}#chatgpt-mermaid-\_r_23p\_ .rough-node .label,#chatgpt-mermaid-\_r_23p\_ .node .label,#chatgpt-mermaid-\_r_23p\_ .image-shape .label,#chatgpt-mermaid-\_r_23p\_ .icon-shape .label{text-align:center;}#chatgpt-mermaid-\_r_23p\_ .node.clickable{cursor:pointer;}#chatgpt-mermaid-\_r_23p\_ .root .anchor path{fill:rgb(175, 175, 175)!important;stroke-width:0;stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_23p\_ .arrowheadPath{fill:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_23p\_ .edgePath .path{stroke:rgb(175, 175, 175);stroke-width:1px;}#chatgpt-mermaid-\_r_23p\_ .flowchart-link{stroke:rgb(175, 175, 175);fill:none;}#chatgpt-mermaid-\_r_23p\_ .edgeLabel{background-color:rgb(0, 0, 0);text-align:center;}#chatgpt-mermaid-\_r_23p\_ .edgeLabel p{background-color:rgb(0, 0, 0);}#chatgpt-mermaid-\_r_23p\_ .edgeLabel rect{opacity:0.5;background-color:rgb(0, 0, 0);fill:rgb(0, 0, 0);}#chatgpt-mermaid-\_r_23p\_ .labelBkg{background-color:rgba(0, 0, 0, 0.5);}#chatgpt-mermaid-\_r_23p\_ .cluster rect{fill:rgb(48, 48, 48);stroke:rgba(255, 255, 255, 0.15);stroke-width:1px;}#chatgpt-mermaid-\_r_23p\_ .cluster text{fill:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_23p\_ .cluster span{color:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_23p\_ div.mermaidTooltip{position:absolute;text-align:center;max-width:200px;padding:2px;font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,"Segoe UI",Helvetica,"Apple Color Emoji",Arial,sans-serif,"Segoe UI Emoji","Segoe UI Symbol";font-size:12px;background:rgb(48, 48, 48);border:1px solid rgba(255, 255, 255, 0.15);border-radius:2px;pointer-events:none;z-index:100;}#chatgpt-mermaid-\_r_23p\_ .flowchartTitleText{text-anchor:middle;font-size:18px;fill:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_23p\_ rect.text{fill:none;stroke-width:0;}#chatgpt-mermaid-\_r_23p\_ .icon-shape,#chatgpt-mermaid-\_r_23p\_ .image-shape{background-color:rgb(0, 0, 0);text-align:center;}#chatgpt-mermaid-\_r_23p\_ .icon-shape p,#chatgpt-mermaid-\_r_23p\_ .image-shape p{background-color:rgb(0, 0, 0);padding:2px;}#chatgpt-mermaid-\_r_23p\_ .icon-shape .label rect,#chatgpt-mermaid-\_r_23p\_ .image-shape .label rect{opacity:0.5;background-color:rgb(0, 0, 0);fill:rgb(0, 0, 0);}#chatgpt-mermaid-\_r_23p\_ .label-icon{display:inline-block;height:1em;overflow:visible;vertical-align:-0.125em;}#chatgpt-mermaid-\_r_23p\_ .node .label-icon path{fill:currentColor;stroke:revert;stroke-width:revert;}#chatgpt-mermaid-\_r_23p\_ .node .neo-node{stroke:rgb(31, 78, 148);}#chatgpt-mermaid-\_r_23p\_ [data-look="neo"].node rect,#chatgpt-mermaid-\_r_23p\_ [data-look="neo"].cluster rect,#chatgpt-mermaid-\_r_23p\_ [data-look="neo"].node polygon{stroke:url(#chatgpt-mermaid-\_r_23p\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_23p\_ [data-look="neo"].swimlane.cluster rect{filter:none;}#chatgpt-mermaid-\_r_23p\_ [data-look="neo"].node path{stroke:url(#chatgpt-mermaid-\_r_23p\_-gradient);stroke-width:1px;}#chatgpt-mermaid-\_r_23p\_ [data-look="neo"].node .outer-path{filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_23p\_ [data-look="neo"].node .neo-line path{stroke:rgb(31, 78, 148);filter:none;}#chatgpt-mermaid-\_r_23p\_ [data-look="neo"].node circle{stroke:url(#chatgpt-mermaid-\_r_23p\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_23p\_ [data-look="neo"].node circle .state-start{fill:#000000;}#chatgpt-mermaid-\_r_23p\_ [data-look="neo"].icon-shape .icon{fill:url(#chatgpt-mermaid-\_r_23p\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_23p\_ [data-look="neo"].icon-shape .icon-neo path{stroke:url(#chatgpt-mermaid-\_r_23p\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_23p\_ .node text{font-size:14px;font-weight:600;letter-spacing:normal;fill:rgb(153, 206, 255);}#chatgpt-mermaid-\_r_23p\_ .edgeLabels text{font-size:13px;font-weight:600;letter-spacing:-0.08px;fill:rgb(153, 206, 255);}#chatgpt-mermaid-\_r_23p\_ .node tspan[font-weight="normal"],#chatgpt-mermaid-\_r_23p\_ .edgeLabels tspan[font-weight="normal"]{font-weight:600;}#chatgpt-mermaid-\_r_23p\_ .edgeLabel .label rect{opacity:1;rx:13px;ry:13px;fill:rgb(0, 14, 26);stroke:rgb(26, 62, 95);stroke-width:1px;}#chatgpt-mermaid-\_r_23p\_ .node rect,#chatgpt-mermaid-\_r_23p\_ .node circle,#chatgpt-mermaid-\_r_23p\_ .node ellipse,#chatgpt-mermaid-\_r_23p\_ .node polygon,#chatgpt-mermaid-\_r_23p\_ .node path{fill:rgb(0, 40, 77);stroke:rgba(255, 255, 255, 0.1);stroke-width:1px;}#chatgpt-mermaid-\_r_23p\_ .node rect{rx:16px;ry:16px;}#chatgpt-mermaid-\_r_23p\_ .mermaid-decision .label-container{fill:rgb(0, 14, 26);stroke:rgb(26, 62, 95);stroke-dasharray:2,2;}#chatgpt-mermaid-\_r_23p\_ .edgePaths .flowchart-link{stroke:rgb(175, 175, 175);stroke-width:1px;stroke-linecap:round;stroke-linejoin:round;}#chatgpt-mermaid-\_r_23p\_ .marker{fill:rgb(175, 175, 175);stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_23p\_ :root{--mermaid-font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,"Segoe UI",Helvetica,"Apple Color Emoji",Arial,sans-serif,"Segoe UI Emoji","Segoe UI Symbol";}Network PacketsProtocol DecoderRectangle DecoderFramebufferDirty Region TrackerGPU RendererDisplay

It will work like this:

1. Receive the modified rectangles.
2. Decode the data.
3. Update only the corresponding regions.
4. Mark the regions as changed.
5. Update the GPU textures.
6. Render only when necessary.

### **Rendering strategy**

My recommendation:

- GPU via wgpu.
- Texture-based rendering.
- Partial texture updates.
- Reusable pixel buffer.
- Optimized format conversion.
- Fewer copies between memory and GPU.
- Configurable VSync.

I would also implement an adaptive FPS system.

| Condition              | Behavior                             |
| ---------------------- | ------------------------------------ |
| Idle screen            | Do not render unnecessary frames     |
| Text being updated     | Update modified regions              |
| Heavy motion           | Batch updates                        |
| Congested network      | Reduce update frequency              |
| Stable network         | Use the available capacity           |

One caveat: traditional RFB servers may send updates at different rates. So 60 FPS will be a capability of the renderer, not a promise that any server will deliver 60 updates per second.

## **6. VNC2 Native specification**

Even if the first version focuses on RFB, we should already reserve an architecture for the modern protocol.

I propose the following identification:

**Protocol identification**

# **VNC2**

Native protocol, version 1.0

**Magic bytes**

# **VNC2**

Logical identification signature. Negotiation should happen over its own endpoint and transport, not by trying to interpret an RFB banner as VNC2.

### **Message model**

All native messages will have:

| Field   | Size     | Description         |
| ------- | -------- | ------------------- |
| Version | 2 bytes  | Protocol version    |
| Type    | 2 bytes  | Message type        |
| Flags   | 2 bytes  | Control flags       |
| Length  | 4 bytes  | Payload size        |
| Payload | Variable | Message data        |

All numeric fields will use Big Endian.

### **Initial message types**

| Code   | Message       | Direction          |
| ------ | ------------- | ------------------ |
| 0x0001 | CLIENT_HELLO  | Client → server    |
| 0x0002 | SERVER_HELLO  | Server → client    |
| 0x0003 | AUTH_REQUEST  | Client → server    |
| 0x0004 | AUTH_RESULT   | Server → client    |
| 0x0010 | DISPLAY_INFO  | Server → client    |
| 0x0011 | FRAME_UPDATE  | Server → client    |
| 0x0012 | FRAME_ACK     | Client → server    |
| 0x0020 | INPUT_EVENT   | Client → server    |
| 0x0021 | CURSOR_UPDATE | Server → client    |
| 0x00FF | CLOSE         | Both               |

This is an initial proposal, not yet a final wire protocol specification.

**An important rule:** we will not develop our own cryptography. With QUIC, protection will be provided by the transport itself. With TCP, we will use modern TLS.

The native protocol will also have size limits, message validation, explicit capability negotiation and protection against malformed messages.

## **7. Final technology stack**

To keep the product truly lightweight, I would make a choice a bit different from a conventional React + Electron application.

**My recommendation is native Rust with egui and wgpu.**

| Component         | Technology            |
| ----------------- | --------------------- |
| Language          | Rust                  |
| Desktop UI        | egui                  |
| Rendering         | wgpu                  |
| Window and events | winit                 |
| TCP communication | Tokio                 |
| TLS               | Rustls                |
| QUIC              | Quinn                 |
| RFB protocol      | Own implementation    |
| Compression       | flate2 / ZRLE         |
| Graphics buffer   | Bytes / Vec           |
| Configuration     | TOML                  |
| Logs              | tracing               |
| Tests             | cargo test            |

This combination avoids depending on an embedded browser to render the interface and keeps control of graphics processing in Rust.

### **Repository layout**

I would use a Cargo workspace:

```
vnc2/
│
├── Cargo.toml
├── README.md
├── LICENSE
│
├── docs/
│   ├── architecture.md
│   ├── protocol-rfb.md
│   ├── protocol-native.md
│   ├── security.md
│   └── compatibility.md
│
├── crates/
│   ├── vnc2-core/
│   │   ├── framebuffer/
│   │   ├── pixel_format/
│   │   └── events/
│   │
│   ├── vnc2-rfb/
│   │   ├── handshake/
│   │   ├── authentication/
│   │   ├── messages/
│   │   └── encodings/
│   │
│   ├── vnc2-transport/
│   │   ├── tcp/
│   │   ├── tls/
│   │   └── quic/
│   │
│   ├── vnc2-native/
│   │   ├── handshake/
│   │   ├── framing/
│   │   └── capabilities/
│   │
│   ├── vnc2-renderer/
│   │   ├── gpu/
│   │   ├── textures/
│   │   └── dirty_regions/
│   │
│   ├── vnc2-input/
│   │   ├── keyboard/
│   │   └── mouse/
│   │
│   └── vnc2-desktop/
│       ├── src/
│       └── assets/
│
└── tests/
    ├── interoperability/
    ├── protocol/
    ├── performance/
    └── security/
```

The separation is intentional: in the future we can reuse `vnc2-rfb` in other interfaces without rewriting the protocol.

## **8. Security and protection against failures**

The client will be processing data received from remote machines. So we need to treat the parser as an attack surface.

I would establish these rules from the first commit:

| Control             | Requirement                                            |
| ------------------- | ------------------------------------------------------ |
| Buffer overflow     | Avoid by construction, using Rust                      |
| Invalid messages    | Reject                                                 |
| Huge payload        | Configurable and mandatory limits                      |
| Decompression       | Output limit and protection against compression bombs  |
| Integers            | Overflow checking                                      |
| TLS certificates    | Validate identity and chain                            |
| Authentication      | Never log passwords                                    |
| Logs                | Do not log sensitive content                           |
| Dependencies        | Vulnerability auditing                                 |
| Reconnection        | Retry limit and backoff                                |

I would also adopt:

- `cargo audit` for known vulnerabilities.
- `cargo deny` for dependency and license policies.
- Fuzzing of the RFB parsers.
- Tests with truncated, corrupted and malformed messages.
- Memory and concurrency tests.

An important detail: the client must not silently accept invalid certificates, nor allow downgrading a modern connection to an insecure one.

## **9. Scope of the first version: VNC2 0.1**

I would not start with QUIC, video or sophisticated features.

First we need to prove that the core works.

**VNC2 0.1: MVP**

Proposed scope

Goal: connect to traditional VNC servers and offer a stable desktop experience.

0 of 14 tasks

**0%**

**Infrastructure**

Rust workspace and crates

Logging and error setup

CI and automated tests

**Protocol**

RFB 3.3 / 3.7 / 3.8 handshake

Authentication and security negotiation

Raw, CopyRect and Hextile

ZRLE and pixel formats

**Experience**

Connection window by IP and port

Framebuffer display

Mouse and keyboard

Resizing and scaling

**Quality**

Tests with TigerVNC and TightVNC

Disconnection handling

CPU, RAM and latency measurement

### **What will be left out of 0.1**

- Own VNC2 server.
- Working QUIC.
- H.264/AV1 codec.
- Remote audio.
- File transfer.
- Android client.
- Relay infrastructure.
- Enterprise management.

Not because they are unimportant. It is because the core has to be reliable first.

## **10. Acceptance and performance criteria**

We need measurable goals, not just the feeling that it got fast.

I propose these initial goals for the MVP:

| Indicator                   | Initial goal                   |
| --------------------------- | ------------------------------ |
| Application startup         | Up to 2 seconds                |
| Idle memory                 | Up to 100 MB                   |
| CPU on a static screen      | Close to 0%                    |
| Rendering                   | Up to 60 FPS, server permitting |
| Graphics updates            | Incremental                    |
| Memory leaks                | Zero                           |
| UI freezes                  | Zero during network operations |
| Compatibility               | RFB 3.3, 3.7 and 3.8           |

These are engineering goals, not yet measured results. We will need to define benchmark machines and conditions.

### **Test matrix**

I would use at least these servers:

[File:TigerVNC logo.svg - Wikimedia Commons](https://images.openai.com/static-rsc-4/TA49zUQseXUGsaNJT1buWuz9AzXek29n77sagdF0L1CYsM32RPjEU3DRFzMN5xvzUrZ_tCDblrr8eVeqindhTkr4j7g96w-D2yLH5jQjPcrI8HJg63eLMC0jcyOnQkqFNm7Xmwf2u8uYobK1LT9-_5ScDCePU4WmvEzeEl_eE9g?purpose=inline)

**TigerVNC**

RFB compatibility and performance tests.

Priority

[File:Tightvnc-logo-new.svg - Wikimedia Commons](https://images.openai.com/static-rsc-4/Y0pNnh30k1GhQ7yDPPgALaLF7GGRI6BokmCPZxwNfMmQl9rVB-oXpZw4hxFFEwuFKHQzCHTvqA53tSOqi45Oqtc_LsmbB3DscKpBVlJhUECwPlPjrwf5rnhh6uAnLMzXgtuAkirQ46-9nBaUPZmahu8P8SPor7plFdOwKh7RPbI?purpose=inline)

**TightVNC**

Authentication and additional encodings.

Priority

[RealVNC Connect 2026 Pricing, Features, Reviews & Alternatives | GetApp](https://images.openai.com/static-rsc-4/DSJLe2o2cLPrBJV_wyoJWNKaurEjkVMoIpdHSxF8LjMWIZ0hW6qVY-YUL9YWpTRoDmwjYnXiD2pi8BcxoANW0baHk8isEEJCXp4jM4J13QdanxA-qDjpOvDKahbPZhKMu-5f4wik2CmJZoxwkvQVmwLJHoipgBQws27DmkMxQ7A?purpose=inline)

**RealVNC**

Interoperability and implementation quirks.

Later

## **11. Evolution roadmap**

1.  Phase 1

    **VNC2 0.1: Legacy Client**

    Working RFB client, interface, keyboard, mouse and framebuffer.

2.  **VNC2 0.2: Graphics Optimization**

    CPU, memory, GPU, rendering and compression optimization.

3.  **VNC2 0.3: Security & Transport**

    TLS, QUIC, certificates and modern connections with compatible endpoints.

4.  **VNC2 0.4: Native Protocol**

    VNC2 Native client and final implementation of the message specification.

5.  **VNC2 1.0: Stable Release**

    Stability, documentation, interoperability and cross-platform distribution.

## **12. My final recommendation**

I would make three choices that I consider fundamental:

1. **Do not reinvent RFB:** implement the existing standard correctly and take advantage of the ecosystem.
2. **Do not develop our own codec:** use established technologies and focus our engineering on transport, framebuffer and rendering.
3. **Do not add a cloud dependency:** VNC2 must work directly over IP, with no mandatory sign-up, account or central server.

QUIC and TLS should be implemented using established libraries, and the native specification should be reviewed before we freeze its codes and structures.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://www.rfc-editor.org&sz=32)

RFC Editor+2

**My vision is to build small, fast and technically very well made software.** We do not need to compete with every AnyDesk feature. We need to do remote access exceptionally well.

### **Next step: turning the architecture into code**

I would start with `vnc2-rfb`, because it is the heart of compatibility.

The first engineering deliverable would be:

- A Cargo workspace that compiles.
- RFB handshake parser.
- Connection state machine.
- Negotiation of versions 3.3, 3.7 and 3.8.
- ServerInit message parser.
- Automated tests with protocol fixtures.

After that, we hook up the framebuffer and start viewing a remote machine.

**One last product decision:** I would keep the name VNC2 provisionally, until we check trademark and domain availability. The technical name of the protocol can be independent of the commercial brand.

I am going to start a project (OpenVNC) to reimplement VNC from scratch.
Open source, faster and more secure! Backed by the community.
What is the best license to use in the repo? MIT after all?
And the technology? GO? RUST?
It has to be portable to every language!

Andréa, now the project has a much better identity: **OpenVNC**.

And I will make an important recommendation: if the intent is to create an open project, maintained by the community, that can be embedded in commercial products, operating systems, applications and other languages, I would choose an architecture different from that of a simple VNC client.

My recommendation is:

# **OpenVNC**

Open Remote Desktop Protocol & Ecosystem

Open Source

Cross-platform

Community-driven

**License:** Apache License 2.0

**Reference implementation:** Rust

**Universal interface:** C ABI + documented protocol

**Languages:** Rust, Go, C, C++, Python, Java, C#, JavaScript and others.

Let us separate three things that are often confused:

1. The language used to implement OpenVNC.
2. The communication protocol between computers.
3. The API that lets other languages integrate OpenVNC.

The protocol must not depend on Rust, Go or any other language.

# **1. Which license to choose?**

I would choose the **Apache License 2.0** instead of MIT.

Both are permissive and allow commercial use, modification, distribution and integration into proprietary products.

But there is an important difference for a software infrastructure project.

| Criterion                      | MIT         | Apache 2.0                                        |
| ------------------------------ | ----------- | ------------------------------------------------- |
| Open source                    | Yes         | Yes                                               |
| Commercial use                 | Yes         | Yes                                               |
| Modification                   | Yes         | Yes                                               |
| Redistribution                 | Yes         | Yes                                               |
| Integration in closed software | Yes         | Yes                                               |
| Copyright notice               | Yes         | Yes                                               |
| Express patent grant           | No          | Yes                                               |
| Rules about changes            | Not required | Requires stating changes in modified files       |
| Complexity                     | Very low    | Moderate                                          |

Apache 2.0 includes an express grant of patent rights by contributors, plus rules on revoking that grant in certain lawsuits.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://apache.org&sz=32)

Apache Software Foundation+2

**Why does this matter?**

Imagine a company uses OpenVNC inside its commercial product. It needs clarity about its usage rights, including with respect to the patents covered by the license.

MIT does not offer the same express grant.

### **My recommendation**

Recommended choice

**Apache-2.0 for all OpenVNC code.**

I would also adopt:

- Documentation: CC BY 4.0.
- Configuration examples: Apache-2.0.
- Protocol specification: Apache-2.0.
- OpenVNC brand: its own trademark policy, independent of the code license.

I would not create a custom license.

Reference: [Official text of the Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0?utm_source=chatgpt.com).

# **2. Go or Rust?**

Here we have an important architectural decision.

Both are excellent languages, but they have different characteristics.

[GitHub - ImplFerris/LearnRust: Rust Learning Resources](https://images.openai.com/static-rsc-4/AAQezU6cmPhXdEmGz8FMX_mwXERCgDpOUm14t7wmIlEJXa2zTLmISZMQ9hLrS8fYxDHct6Kqq8O0sRZTB8kgDENuypnVugSpGglePSvyxip7v0OlFz0j5BW9oV7rWhonKqkPqbyF9KLqUIYk7Bl9qdJRCWt54bTM9hpzgghVz3Q?purpose=inline)

**Rust**

My choice for the Core

- Excellent memory control.
- No garbage collector.
- Memory safety.
- Great performance.
- Excellent for parsers, codecs and rendering.

[Open Source Symbolism: Exploring the Stories Behind Project Mascots and Logos](https://images.openai.com/static-rsc-4/P8j3pmjZ4_ubYvtsDkGxD-OJviz3zwWNZ6OKkhCV07lIukwEI6vnhP5iK_Y6fpkLV_jIMUQFyOV1MfUbRAkx5rMsvCNxKHTWsy2ztGFou8y7bvrIlnCyO8baP4SBAKlOYZFzkWuKNLfb9EYfuICAhGmyOpt1f07o_lVLCyj3q8s?purpose=inline)

**Go**

Excellent for tools and services

- Simple concurrency.
- Fast development.
- Good portability.
- Excellent for network services.
- Its own garbage collector and runtime.

My assessment:

| Requirement                   | Rust      | Go                |
| ----------------------------- | --------- | ----------------- |
| Low-level performance         | Excellent | Very good         |
| Memory control                | Excellent | Managed           |
| Memory safety                 | Excellent | Excellent         |
| C ABI integration             | Good      | Possible, with cgo |
| Standalone binary             | Yes       | Yes, with runtime |
| Protocol development          | Excellent | Excellent         |
| Embedded / systems            | Excellent | More limited      |
| Native libraries              | Excellent | Very good         |

**I would choose Rust for the reference implementation.**

Not because Go is slow. It is not. But because OpenVNC will have performance-sensitive operations: graphics decoding, framebuffer manipulation, compression, transport and event processing.

Rust offers very attractive control in these components.

# **3. The most important decision: language independence**

Here is the secret to making OpenVNC truly universal.

**We should not build a Rust library and then try to adapt it to other languages. We should build a language-independent protocol and a universal API.**

I would split this into three interfaces.

## **OpenVNC Universal Architecture**

**OpenVNC Protocol Specification**

Language-independent documentation, binary formats and communication rules

**OpenVNC Core (Rust)**

Reference implementation

Performance Engine

**OpenVNC C API / ABI**

Stable, documented binary interface

C / C++

Go

Python

Java

C#

Node.js

PHP

Swift

Kotlin

### **Layer 1: Protocol Specification**

This is the public specification.

Any developer will be able to implement the protocol without using our Rust code.

For example, someone could build an OpenVNC server entirely in Go, while another developer builds a client in C++.

Both will work because they follow the same specification.

### **Layer 2: Core Library**

Our official implementation will be written in Rust.

It will provide:

- Parser and serializer.
- Handshake.
- Authentication.
- Transport.
- Framebuffer.
- Encodings.
- Keyboard and mouse events.
- Session management.

### **Layer 3: C ABI**

This is the universal bridge.

Rust lets you expose functions through the `extern "C"` convention, with compatible structures using `#[repr(C)]`.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://doc.rust-lang.org&sz=32)

The Rustonomicon+1

This makes it possible to build a shared library:

- Windows: DLL.
- Linux: SO.
- macOS: DYLIB.

Other languages will be able to consume this library through bindings.

**One rule:** never directly expose internal Rust structures, `String`, `Vec`, traits or language-specific types. The public interface will have opaque handles, fixed-size types, explicit buffers, callbacks and error codes.

We will also have a versioned API, so future versions do not break existing integrations.

## **4. How will other languages use OpenVNC?**

Conceptual example of how a developer would consume the API:

| Language  | Integration            |
| --------- | ---------------------- |
| C         | Official header        |
| C++       | RAII wrapper           |
| Go        | cgo or native binding  |
| Python    | ctypes / cffi          |
| Java      | JNI / JNA              |
| C#        | P/Invoke               |
| Node.js   | N-API                  |
| PHP       | FFI                    |
| Swift     | C interop              |
| Kotlin    | JNI                    |

The Rust implementation will be consumed by all these languages without us having to reimplement the graphics engine in each one.

Go can also produce shared libraries with C integration, although that involves cgo and some distribution limitations.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://doc.rust-lang.org&sz=32)

The Rustonomicon+1

### **But there is an important difference**

We need to offer two paths:

1. **SDK:** for those who want to embed the OpenVNC library in their application.
2. **Protocol:** for those who want to implement their own client or server without depending on our library.

This is what makes the project truly language-independent.

# **5. The protocol must be independent of the implementation**

I would create our own specification, but keep RFB as the first interoperability protocol.

RFC 6143 describes how RFB works, including the handshake, pixel formats, encodings and extensions. It is our main reference for implementing compatibility without copying third-party code.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://www.rfc-editor.org&sz=32)

RFC Editor+1

My proposal would be:

| Component          | Name             |
| ------------------ | ---------------- |
| Legacy protocol    | RFB              |
| New protocol       | OpenVNC Protocol |
| Official library   | OpenVNC Core     |
| Universal API      | OpenVNC ABI      |
| Official client    | OpenVNC Client   |
| Official server    | OpenVNC Server   |
| Tools              | OpenVNC Tools    |

I would avoid mixing RFB with the new protocol.

The OpenVNC Protocol should have its own version, capability negotiation, well-defined messages and an independent transport.

### **Specification requirements**

- Big Endian for numeric fields.
- Documented message identifiers.
- Explicit size limits.
- Version and capability negotiation.
- Compatibility across versions.
- Mandatory encryption on the modern transport.
- Architecture-independent data formats.
- Standardized error handling.
- Public conformance tests.

The specification must allow a Go implementation and a Rust implementation to exchange messages and run the same session with no differences in behavior.

# **6. Recommended GitHub structure**

I would organize the project as a monorepo from the start.

```
openvnc/
│
├── README.md
├── LICENSE
├── NOTICE
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
├── SECURITY.md
├── GOVERNANCE.md
│
├── specification/
│   ├── protocol/
│   │   ├── overview.md
│   │   ├── handshake.md
│   │   ├── transport.md
│   │   ├── authentication.md
│   │   ├── graphics.md
│   │   └── compatibility.md
│   │
│   ├── abi/
│   │   └── c-api.md
│   │
│   └── RFC/
│
├── core/
│   ├── crates/
│   │   ├── openvnc-core/
│   │   ├── openvnc-rfb/
│   │   ├── openvnc-protocol/
│   │   ├── openvnc-transport/
│   │   ├── openvnc-security/
│   │   ├── openvnc-codecs/
│   │   ├── openvnc-framebuffer/
│   │   └── openvnc-ffi/
│   │
│   └── Cargo.toml
│
├── bindings/
│   ├── c/
│   ├── cpp/
│   ├── go/
│   ├── python/
│   ├── java/
│   ├── csharp/
│   ├── nodejs/
│   └── swift/
│
├── clients/
│   ├── desktop/
│   ├── web/
│   └── cli/
│
├── servers/
│   └── reference/
│
├── examples/
│   ├── c/
│   ├── go/
│   ├── python/
│   └── nodejs/
│
├── conformance/
│   ├── protocol-tests/
│   ├── interoperability/
│   └── fuzzing/
│
└── .github/
    ├── workflows/
    ├── ISSUE_TEMPLATE/
    └── PULL_REQUEST_TEMPLATE.md
```

This structure lets the community contribute in independent areas.

For example, someone can develop the Python binding without having to modify the Rust core.

# **7. How do we keep the project truly community-driven?**

I would adopt a few rules from day one.

**Governance:**

- Public development.
- Public roadmap.
- Technical discussions via GitHub Discussions.
- RFCs for major protocol changes.
- Mandatory Pull Requests.
- Review by at least one other maintainer.
- Signed releases.
- Semantic versioning.
- Security policy for vulnerabilities.

**Contributions:**

My choice would be to use the DCO (_Developer Certificate of Origin_) instead of requiring a complex CLA from every contributor.

The DCO lets each developer certify the origin of and rights to their contributions using `Signed-off-by` in commits.

This reduces bureaucracy for an open community.

I would also create a dependency policy: no library is brought in without checking its license, maintenance and vulnerabilities.

# **8. OpenVNC technical goals**

I would set the following goals:

| Pillar             | Goal                                     |
| ------------------ | ---------------------------------------- |
| Performance        | Low latency and efficient processing     |
| Security           | Modern cryptography and memory safety    |
| Portability        | Windows, Linux and macOS                 |
| Interoperability   | Implementations in any language          |
| Compatibility      | RFB 3.3, 3.7 and 3.8                     |
| Extensibility      | New codecs and transports                |
| Independence       | No mandatory central service             |
| Community          | Open, documented development             |

A note: RFB compatibility does not automatically mean compatibility with every vendor's proprietary extensions. We will have a conformance matrix and real tests.

# **9. My final decision for OpenVNC**

# **OpenVNC**

Proposed Technical Foundation

License

**Apache-2.0**

Core

**Rust**

Universal ABI

**C ABI**

Legacy protocol

**RFB**

Modern protocol

**OpenVNC Protocol**

Specification

**Language Agnostic**

Governance

**Community-driven / DCO**

Repository

**Monorepo**

**Core principle**

Any developer will be able to implement OpenVNC in any language, without depending on the official Rust implementation.

## **10. Next step: the project's official foundation**

Before starting to code, I would write the foundational documents:

1. `README.md`: OpenVNC overview and vision.
2. `ARCHITECTURE.md`: overall architecture.
3. `PROTOCOL.md`: protocol principles and structure.
4. `SECURITY.md`: security model.
5. `GOVERNANCE.md`: community governance.
6. `CONTRIBUTING.md`: how to contribute.
7. `LICENSE`: Apache 2.0.

My suggestion is not to start by writing thousands of lines of Rust. First we establish the contract that every implementation must follow.

**The real success of OpenVNC will be when someone can write a server in Go, a client in Python and a library in C++, and they all talk to each other perfectly.**

This is the kind of project that can become infrastructure for many other pieces of software.

One last thing: before publishing, it is worth checking whether the OpenVNC name is available as a trademark and as a GitHub organization. The project name and the right to use a trademark are separate questions from the code license.

With all of this, put together a working architecture! Keep in mind the server will be implemented in RUST! We will do the CLIENT later, focus on the server\![$deep-research](app://connector_openai_deep_research)&#x20;

# OpenVNC Server Architecture in Rust

**OpenVNC** is a community-driven open-source remote access project, with the server written in Rust and licensed under Apache-2.0. The server must serve legacy VNC/RFB clients (RFC 6143) and, in the future, the native OpenVNC protocol over QUIC. The goals include compatibility with existing VNC, modern security, high performance and cross-platform portability. As functional requirements, the server must accept multiple concurrent clients, support multi-monitor setups and variable DPI, and allow secure remote control (keyboard, mouse). Non-functional requirements include low latency, efficient CPU/memory use (for example, avoiding unnecessary buffer copies), and robustness against errors. We must consider threats such as man-in-the-middle attacks on the connection, injection of malicious data by the client (malformed protocol), or resource abuse (DoS by flooding FramebufferUpdates). The trust boundaries are clear: the server trusts only the kernel and safe Rust libraries to operate, all client input must be validated, and the modern transport (TLS/QUIC) provides confidentiality and integrity.

## Architecture Overview

The OpenVNC server will have these main components:

- **RFB Legacy Server**: a TCP socket (port 5900) that implements the RFB handshake and messages (versions 3.3, 3.7, 3.8) per RFC 6143. It accepts the legacy video/rectangle encodings (Raw, CopyRect, Hextile, ZRLE, etc.) and client input events (keyboard, mouse) following the format specified in the RFC. The basic flow is: TCP connection → version and security mode negotiation (for example, “None” or VNC Auth) → ClientInit (_shared_ flag) → ServerInit (width, height, pixel format) → **FramebufferUpdateRequest** and **FramebufferUpdate** loop. If the client asks for a full update (`incremental=0`), the server sends the whole framebuffer; if incremental (`=1`), it sends only the modified regions (dirty rectangles). The server should only respond after receiving a request, pacing the rectangles it sends so it does not overwhelm slow clients.

- **OpenVNC Native Server**: (planned) a separate server, on another port (for example, UDP over QUIC), that uses the _new_ OpenVNC _protocol_. It will include its own handshake and defined message exchanges, carried over QUIC (via _quinn_) or TCP+TLS. The design of this native protocol will define control messages, video updates (possibly H.264/AV1 codec frames), and input events, all with built-in encryption and authentication.

- **Shared Modules**: common logic used by both modes. This includes the **screen capture layer**, which abstracts OS APIs to get pixels from the screen; the **input injection layer**, which turns RFB events into keyboard/mouse events in the operating system; and the **encodings core**, for rectangle compression. There will also be a generic transport library (_openvnc-transport_) that manages TCP/TLS connections (using _tokio_ and _rustls_) and QUIC connections (using _quinn_).

- **Process Control**: the server will listen for network connections, and for each client it will create an isolated async (tokio) task. Each client session will keep its own state (e.g. previous screen for diffing, shared/exclusive mode, permissions). There will be a central component for continuous screen capture (perhaps on a separate thread/task) that makes the current frames available to all sessions. Synchronization between capture and frame sending will be done via _async_ MPSC channels or similar structures, avoiding blocking I/O.

In terms of _deployment_, the server will be a configurable cross-platform executable (Windows, Linux, macOS). By default it will listen on TCP port 5900 for RFB, with an option to enable QUIC on another port. It can run as a service or in a graphical session, subject to the permission limits for capture/injection.

## Rust Modularization and Crates

The proposed layout is a Cargo workspace with crates split by responsibility. Example crates (illustrative names):

- **openvnc-server-core**: will define the central data models (for example, `PixelFormat`, `Rectangle`, Framebuffer structures), and transport-independent components (such as buffer utilities, logging, metrics).
- **openvnc-server-rfb**: implements the RFB protocol per RFC 6143. It includes the handshake parser (versions 3.3/3.7/3.8), VNC authentication (DES, if enabled), the message state machine, and the supported encodings. Functions such as `handle_framebuffer_update_request()` decide which rectangles to send, using the encoders (Raw/Hextile/ZRLE). It also contains support for pseudo-encodings (e.g. Cursor and DesktopSize) per the specification.
- **openvnc-server-native**: a sketch of the native OpenVNC protocol. It contains the application message definitions (handshake, modern authentication, frame updates, control) and their (de)serialization. For example, structures for `ClientHello`, `ServerHello`, `FrameUpdate`, etc., with versioning and capability flags. This crate would be used on the QUIC/TLS path.

- **openvnc-transport**: abstracts the network layer. Implements TCP and UDP listeners, with _tokio_ (async) support. Integrates _rustls_ for TLS 1.3 on TCP connections, and _quinn_ for QUIC. Provides simplified connections for the RFB and native modules to communicate over (for example, chaining QUIC streams or TLS connections).

- **openvnc-screen**: abstraction for screen capture. Defines trait(s) such as:

  ```rust
  pub trait ScreenCapture {
      /// Captures the next frame of the primary screen, returning the pixels.
      fn capture_frame(&mut self) -> Result<ScreenFrame>;
      /// Lists the available devices/monitors.
      fn list_displays(&self) -> Vec<DisplayInfo>;
      /// Optionally, detects changes (XDamage or similar).
  }
  ```

  Each platform will have an implementation: on Windows, using the **Desktop Duplication API** (via DXGI or _Windows.Graphics.Capture_); on Linux/X11, using XCB/X11+SHM or the Damage extensions (the scrap crate uses XCB+SHM+RandR); on Wayland, using PipeWire or xdg-desktop-portal (scrcap/PipeWire) if available. On macOS, using CoreGraphics/Quartz (e.g. ScreenCaptureKit). These implementations can use crates such as _scrap_ or _scrcap_; note that on Linux _scrap_ requires XCB and RandR, while _scrcap_ relies on PipeWire (requires PipeWire headers at runtime). The crate defines pixel buffers (`ScreenFrame`) in standard formats (e.g. BGRA8) to pass on to the RFB encoder.

- **openvnc-input**: abstraction for injecting keyboard/mouse events into the OS. Defines a trait such as:

  ```rust
  pub trait InputInjector {
      fn inject_key(&self, key: KeySym, down: bool) -> Result<()>;
      fn inject_pointer(&self, x: u16, y: u16, buttons: u8) -> Result<()>;
  }
  ```

  Implementations will use libraries such as _rdev_ or _enigo_, or native APIs (Windows: SendInput; X11: XTest/FakeInput; Wayland: via the portal if possible; macOS: CGEventPost). The crate may involve privilege requirements: for example, on Linux the process may need to be root or belong to the `input` group to emulate global events. Note that _rdev_ only works on X11 and warns that on Wayland you need to run as root or in the `input` group.

- **openvnc-config**: handles loading the configuration file (for example, TOML). Defines parameters such as `listen_addr`, `tls_cert_path`, allowed authentication modes, limits (max clients), etc., with secure default values. It could use crates such as _config_ or _serde_.

Each crate will have its own tests. For example, _openvnc-server-rfb_ will have unit tests for parsing RFB messages (e.g. comparing sample bytes with structures), and property/fuzzing tests on parsers. _openvnc-screen_ will have simulated integration tests using a dummy backend.

## Platform Abstractions and Limitations

Capture and injection need to deal with operating system quirks:

- **Windows**: the server will need to run in a user session with GUI access. For capture, use the _Desktop Duplication API_ (requires Windows 8+) or _GDI BitBlt_ as a fallback. For injection, _SendInput_ works but can be blocked by UAC or the Secure Desktop. On multi-monitor hardware, Desktop Duplication already handles extended displays. Watch out for DPI/scaling: the API returns physical pixels natively. On Windows, we can use _winrt_ or _windows-rs_.
- **Linux (X11)**: with X11, we can use XGetImage or XShm to capture, and XDamage to update only the parts that changed. Or use XRecord (older). For input, X11 offers XTestFakeKeyEvent/XTestFakeButtonEvent. This requires a valid X connection (or DISPLAY=...). On distributions using Wayland, classic X11 may be absent or insecure. Modern Linux would preferably use PipeWire (via _scrcap_) for capture and libinput/uinput for injection. However, on pure X11: _rdev_ and _scrap_ work on X11, but _rdev_ does not detect on Wayland. On pure Wayland, there is no global capture/injection API; one approach is to use **xdg-desktop-portal** so the user approves the screen capture, and _uinput_ to inject if the compositor allows it. Important: the server may need to run as root or have elevated capabilities to create virtual devices (e.g. /dev/uinput).
- **macOS**: requires the “Screen Recording” and “Accessibility” permissions for the application to access the screen or inject events. Capture can use _CGDisplayStream_ (macOS 10.15+) or _CGWindowListCreateImage_. Injection uses _Quartz Event Services_ (CGEventPost). The _rdev_ crate partly handles Mac (the terminal must be added to Accessibility). Retina (high DPI) screens will return high-resolution frames, so scaling adjustments may be needed.

- **DisplayTopology**: the server must query the monitor layout (resolutions, offsets): on Windows via the Win32 API (EnumDisplayMonitors), on Linux via RandR or PipeWire, on macOS via NSScreen. This makes it possible to compose a single framebuffer that includes all of them. Hot-plug changes (monitor plug/unplug) must send the _DesktopSize_ pseudo-encoding (code -223) to the client so it resizes the window.

## Capture and Rendering Pipeline

The server captures full screen frames in a loop (for example, 30-60 FPS) or using change detection. The typical pipeline:

1. **Getting the frame**: the `ScreenCapture` implementation provides a continuous `ScreenFrame` of the screen (for example, in BGRA or ARGB format). Each frame contains `width×height` pixels.

2. **Change detection**: we can compare the new frame with the previous one to identify “dirty” rectangles. E.g.: compute a bounding box from the pixel difference. On X11, the XDamage extension can report changed regions to avoid capturing everything repeatedly. On Windows/DirectX, it is possible to get only the updated parts (Desktop Duplication reports changed areas). On Wayland/PipeWire, we receive each full frame, so we diff it.

3. **Framebuffer update**: the server keeps a _master framebuffer_ that reflects the current state shown to clients. When it detects changes, it applies them to the framebuffer and marks rects.

4. **Rendering for the client**: on receiving a `FramebufferUpdateRequest` from a client (incremental or full), it computes the rectangles to send. For each rectangle, it picks an **encoding**. Examples:
   - **Raw** (raw copy): sends pixels without compression (universally compatible).
   - **CopyRect**: if parts of the screen were moved (dragged windows), reuses data from existing regions.
   - **Hextile**: subdivides the rectangle into tiles and applies internal RLE (good for areas of uniform color).
   - **ZRLE**: subdivides into tiles, applies Zlib + RLE (good for photos or images).
   - (Optional) **TRLE** (Tight RLE): byte stream RLE encoding, used by some servers for older VNC; however, RRE and TRLE are obsolete in 3.8.

   The client will have sent a list of supported encodings (via `SetEncodings`), so we only use the compatible ones. We usually use ZRLE for photos, Hextile for well-divided areas, CopyRect for simple moves. The server must ensure the payload does not exceed limits (for example, every tile decodable by the client).

5. **Independent cursor**: ideally, we handle the mouse cursor separately. RFB allows sending the _Cursor_ pseudo-encoding (−239) to update only the pointer, saving bandwidth. We can, for example, leave the cursor out of the main _framebuffer_ capture and instead send its image and position via that encoding. This avoids duplicating the cursor in updates.

6. **Multiple monitors**: the framebuffer can span several monitors side by side. If the layout changes (the user plugs in a monitor, resizes screens), the server sends a _DesktopSize_ update (pseudo-encoding −223) with the new total width/height, and performs a new `ServerInit`. In practice, many servers simply restart the session or use the _ExtendedDesktopSize_ pseudo-encoding. The client adjusts its viewport.

7. **Synchronization**: if several clients are connected, the server will use the same frame stream for all of them. It can keep independent write tasks for each client's socket. If a client is slow (high latency), we can drop very old updates (backpressure). For example, keep a bounded ring buffer of FramebufferUpdate _requests_ to avoid queuing hours of data. A common strategy is to always send the most recent available frame when the client asks, skipping intermediate frames.

## RFB Pipeline (Legacy, RFC 6143)

Implementing an RFB server means following the RFC 6143 handshake and message formats:

1. **Version handshake**: on connecting (TCP), the server sends its protocol version in ASCII: `"RFB 003.008\n"` (for RFB 3.8) or another compatible version. The client replies the same way. Example: the server accepts 3.3 to 3.8 connections; if the client uses an unknown version, we treat it as 3.3 (as the RFC recommends).

2. **Security types**: the server sends `uint8 nTypes` and then lists the supported types. Normally:
   - `None (1)`: no authentication, allowed but insecure (anyone can connect).
   - `VNC Authentication (2)`: based on DES with an 8-byte key (password). The server sends 16 random bytes, the client encrypts them with DES and returns them; then the server sends `SecurityResult`.
     (Extra types, such as VeNCrypt/TLS, are optional but complicate interoperability, since few clients support them. The RFC warns that DES authentication is **weak** and does not protect against active attacks; using a secure tunnel through external SSH/IPsec is recommended.)

3. **SecurityResult**: after the handshake above, the server sends 4 bytes: status 0=OK or 1=failed, possibly with an error message. If OK, it proceeds. (If it fails, it closes the connection.)

4. **ClientInit**: the client sends 1 _shared-flag_ byte: non-zero to allow sharing the session with other connected clients, zero for exclusivity (disconnect the others). The server must honor this flag; if it does not support multiple users, it can ignore it or force exclusivity.

5. **ServerInit**: the server replies with: 2 bytes width, 2 bytes height, 16 bytes `PIXEL_FORMAT`, 4 bytes name length, followed by the desktop name (e.g. `"OpenVNC Server"`). The `PIXEL_FORMAT` defines the color depth (e.g. 32 bpp, true-color), and will be the server's natural format (the client can request another via SetPixelFormat). PIXEL_FORMAT structure (16 bytes) per the RFC:

   ```
   bits-per-pixel, depth, big-endian-flag, true-color-flag, red-max, green-max, blue-max, red-shift, green-shift, blue-shift, padding(3).
   ```

   This layout must be sent exactly.

6. **Additional negotiation**:
   - **SetPixelFormat**: the client can send this command to ask for a different pixel format. The server must convert the frames (for example, from BGRA to RGB888) before sending. Implementing every format is optional; at least `true-color` must be supported.
   - **SetEncodings**: the client states which encodings it accepts. The server will use only those.

7. **Main Loop**: the client sends control messages:
   - **FramebufferUpdateRequest (type 3)**: requests updated areas (full or incremental). RFC table: `type=3`.
   - **PointerEvent (type 5)**: contains the button mask and position (x,y). The server turns this into local events. Buttons: bit 0=left, 1=middle, 2=right, more for scroll (bits 3/4).
   - **KeyEvent (type 4)**: key pressed or released. The server maps the code to a KeySym and injects it.
   - **ClientCutText (type 6)**: the client pasted local text. It can be ignored (in the MVP), or forwarded to the server's clipboard.

   The server replies mainly with **FramebufferUpdate (type 0)** containing rectangles for the FramebufferUpdateRequest. Other server messages include _SetColorMapEntries_ (not used in true-color), _Bell_, _ServerCutText_ (copy text from the server to the client), and the _Cursor_ pseudo-encoding. Each rectangle in the FramebufferUpdate has x, y, width, height and encoding. See RFC 7.6.1 for the format (header + sequence of rectangles).

8. **Encodings and Compression**: the server must implement at least Raw, CopyRect, Hextile and ZRLE. The RFC notes that RRE and Hextile are **obsolete** (ZRLE/TRLE give better compression). In practice, use ZRLE (zlib+RLE encoding) for images/gifs, and CopyRect for dragging windows. The RFC table includes the _Cursor_ (−239) and _DesktopSize_ (−223) pseudo-encodings. Validate all encoding and size values before sending so the client is not corrupted.

9. **RFB Channel Security**: by default, the RFB+TCP connection is not encrypted. That is why we **do not rely on the privacy** of the channel. The server should log or warn that it is insecure, and recommend using SSH/VPN or external TLS. If TLS (VeNCrypt) is included, only standardized implementations should be used. But be careful: most “legacy” clients (TigerVNC, RealVNC, TightVNC) do not support VeNCrypt or SASL, so full 100% compatibility is unlikely. A reasonable goal is conformance with _RFC 6143 and public extensions_ (excluding proprietary or obsolete variants).

In short, the Rust **RFB server** will strictly follow the protocol as described, using _#[repr(C)]_ binary structures or buffer read methods (`tokio::io::AsyncReadExt`) for the handshake and messages. All parsing must check bounds (e.g. not accept an absurd frame width, not allow negative values, test DES failures, etc.) to avoid vulnerabilities. As a security note, the RFC itself warns that classic VNC authentication is **weak** and “was not designed for untrusted networks”, strongly recommending encrypted channels over the protocol.

## Transport

- **Classic RFB (TCP/TLS)**: the server listens on TCP (port 5900 by default). It can optionally support TLS 1.3 (using _rustls_) to protect the classic RFB protocol, but this is **not common** in legacy clients: neither RealVNC nor TigerVNC enable TLS by default. If implemented (via the VeNCrypt extension/RFC 6143 SecType 256 or similar), it must use safe libraries such as _rustls_. As an alternative, the administrator is advised to set up an SSH/VPN tunnel. The server _must not_ try to speak QUIC on a TCP/RFB connection, since RFB clients do not understand it.

- **OpenVNC Protocol (QUIC/TLS)**: alongside TCP, the server will have a QUIC (UDP) listener using _quinn_. All messages of the new protocol will be sent on this channel. _quinn_ provides built-in TLS 1.3 and bidirectional streams. The plan is to use multiple streams: for example, one stream for control, one for video, another for input, etc. If UDP is blocked, there can be an optional fallback to TCP+TLS in the OpenVNC protocol. The key point is **not to mix both protocols**: a session is either RFB over TCP or OpenVNC over QUIC. The server configures TLS certificates (preferably from a recognized CA) for authentication. Avoid downgrade: if an OpenVNC client expects QUIC and the server only answers RFB, it must fail.

## Native OpenVNC Protocol (future)

The native protocol (over QUIC) is yet to be defined, but some key points:

- **Secure handshake**: when connecting via QUIC, negotiate the protocol version (e.g.: OpenVNC v1.0) and user authentication (mTLS certificates or another scheme). For example, `CLIENT_HELLO` and `SERVER_HELLO` messages can exchange capabilities and authentication methods. Channel security is guaranteed by QUIC/TLS itself, so we do not need to encrypt content on top of it.

- **Messages and formats**: define messages such as _FrameUpdate_ (with id, timestamp, frame data or references to a video stream), _InputEvent_ (format similar to RFB but possibly with extensions for touch or gestures), _StreamControl_, _ClipboardData_, etc. Each type must have a header (code, size, flags) and a payload. Numeric fields in Big Endian, clear alignment, and enforced limits (for example, maximum image size, overflow tests). It is crucial to design the protocol for evolution: include a `version` field in critical messages and allow extension.

- **Capability negotiation**: right at the start, the client and server exchange which features they support (e.g.: “supports multiple monitors”, “supports the H.264 codec”, “supports file transfer”). This avoids sending data the receiver does not understand.

- **Video stream**: for video or animation scenarios, we could use dedicated streams with codecs (H.264/AV1). The server could send encoded data in real time; the client renders it. This mechanism would complement the rectangle encodings (which remain available).

- **Flow control**: if the client falls behind, it should be able to pause or describe how much data it can process. Perhaps there would be a bidirectional congestion control flow (but QUIC already does that at the transport level).

This native specification will be formalized in its own document, with security analysis and threat models before it is frozen (a kind of internal RFC). In all cases, though, we will **not** invent our own cryptography: we will use TLS/QUIC for confidentiality and trust.

## Authorization and Security

- **User authentication**: By default, the server can use _None_ or a simple password (not recommended). Ideally, integrate with system users (e.g., PAM on Linux) or public keys. In corporate environments, multi-factor authentication can be added. For RFB, we can implement a simple password mechanism (DES encryption) but encourage a shortened _DesktopSize_: preferably use TLS with a separate login. With QUIC, we would use certificates or tokens.

- **Permissions**: Distinguish viewing (only seeing the screen) from control (being able to click/type). This can be negotiated during authentication (“viewer” vs “operator” user). Without active consent from the local user, ideally the server does not take control without a prompt. We could provide an interactive option (like the VNC Group's [“Allow…”](https://tools.ietf.org/html/rfc4535)).

- **Resource protection**: limit max connections per IP, throttle input events (to prevent DoS). Audit logs: record connections, disconnections, login failures, special commands. Passwords are never stored in plain text.

- **Firewall and exposure**: advise that the server sit behind a firewall or only on localhost by default, with the administrator opening ports explicitly. The daemon can listen only on `127.0.0.1` by default (requiring SSH/VPN for external access), unless configured for all interfaces.

## Performance

For high performance, we will use _tokio_ (async Rust) and Rust's low-level features:

- **Concurrency**: one tokio _Task_ per client, with an _MPSC channel_ to receive frames from the capturer. The screen capturer can be an independent _task_ that periodically (or reactively) sends new frames to a broadcaster. Encoding of each rectangle can be done in parallel (e.g. ZRLE blocks on different threads) if needed.

- **Avoiding copies**: capture returns a byte buffer (for example, `Vec<u8>` or a slice). Whenever possible, compress that buffer directly (ZRLE) without copying. Reusing buffers (`Vec`) with enough _capacity_ for the screen size avoids constant allocation. For example, Scrap provides a `Frame` that already manages the memory; we can convert/paste straight into the encoder.

- **Thread pool**: tokio natively manages threads, but for CPU-heavy operations (compression), we can use `spawn_blocking` or a dedicated pool. Optionally, use _rayon_ for parallel tasks (such as tile compression).

- **GPU**: as a server, we normally do not encode video on the GPU. But if needed in the future, we could use APIs such as NVENC (via a library) for video streams. In the MVP, we will use the CPU.

- **Rate control**: allow limiting FPS or data rate via configuration. E.g., if the network or the client cannot handle 60 FPS, drop to 30 FPS.

- **Measurements**: establish benchmarks (e.g.: measure frame round-trip latency, throughput in bytes/s) on standard machines. For example, initial targets: 1080p at 30 FPS without exceeding 20% CPU on common hardware.

## Observability

- **Structured logs**: use crates such as _tracing_ for events (connection started, client authenticated, errors). In production, logs at the _info/warn/error_ levels; _debug_ for development. **Never log** passwords or the user's screen data.

- **Metrics**: expose counters (active clients, bytes transmitted, frames sent) via Prometheus or similar. Request latency per client. Number of authentication failures.

- **Tracing/diagnostics**: on failure, crashing the server shows a stack trace (Rust panics have good messages), but it is better to catch and record it. Install global panic handlers to log before shutdown.

- **Crash handling**: Rust prevents segfaults, but we must validate inputs so we do not `unwrap()` improperly. Use `#[cfg(debug_assertions)]` for extra checks during development.

## Testing and Conformance

- **Unit**: RFB parser functions (interpreting bytes), encoders (checking output against fixed samples), pixel conversion. _openvnc-server-core_ can have a symmetric round-trip test (client->server->client).

- **Fuzzing**: use _cargo-fuzz_ to feed the RFB parser random data, making sure there is no panic/corruption. Test edge cases: very small messages, invalid header, etc.

- **Integration with real VNC**: open connections to well-known servers (TigerVNC, TightVNC, RealVNC) and check that the _client_ sees the screen correctly. Also do the reverse: connect popular clients to our server. In particular, test different encodings: request only Raw, only Hextile, etc.

- **Platforms**: set up tests on Windows, Linux, macOS. For example, on Linux use _xvfb_ or Wayland. CI should cross-compile for x86_64, aarch64, etc. targets.

- **Supply Chain**: use `cargo audit` for dependencies; `cargo deny` for licenses. No dependency without a compatible license (Apache2/MIT).

- **Security**: besides fuzzing, write adversarial protocol tests (for example, the client sends a `FramebufferUpdateRequest` covering an invalid area, or a malformed one) and confirm that the server rejects connections or closes without failing internally.

## Implementation Roadmap

1. **Phase 0.1: RFB MVP**:
   - Initial architecture. Basic RFB server, runs the handshake and sends static Raw frames of the screen. Basic keyboard/mouse reading. Minimal interoperability test. Criterion: connect with TigerVNC and view the framebuffer.
2. **Phase 0.2: Video Improvements**:
   - Implement the Hextile and ZRLE encodings. Incremental vs full differentiation. Support for multiple monitors and DesktopSize.
   - Optimized capture pipeline (XDamage/PipeWire). Criterion: capture window movement with low CPU use, stream a simple animation at 30FPS.
3. **Phase 0.3: Security and Transport**:
   - TLS 1.3 via rustls on RFB (see config). Implement password authentication (optional).
   - Establish and test QUIC connections without application logic (TLS handshake only).
   - Criterion: clients configured for TLS connect without a screen (complete handshake).
4. **Phase 0.4: Native Protocol and Advanced Features**:
   - Initial specification of the OpenVNC protocol (v1.0). Code to listen on QUIC and exchange messages (no video yet).
   - Introduce video codecs (H.264) for streaming attempts.
   - Support basic file transfer and clipboard synchronization.
   - Criterion: OpenVNC connection between client and server, screen sent using a working new codec.
5. **Phase 1.0: Stable**:
   - Complete documentation, defined C-ABI APIs, examples. Performance polish and bug fixes. Public release version.

## Example Repository Structure and Internal API

Sketch of a monorepo:

```
openvnc-server/
├── Cargo.toml (workspace)
├── src/
│   ├── main.rs (starts the server)
│   ├── config.rs
│   ├── screen.rs      // defines the ScreenCapture trait and implementations
│   ├── input.rs       // defines the InputInjector trait
│   ├── protocol_rfb.rs// RFB state/handshake
│   ├── protocol_native.rs // future state
│   └── transport.rs   // connection abstraction
├── openvnc-server-core/
│   ├── src/…         // PixelFormat, Framebuffer, etc. definitions
├── openvnc-server-rfb/
│   ├── src/
│   │   ├── handshake.rs
│   │   ├── messages.rs // struct definitions for each message
│   │   ├── encoder.rs
│   │   └── server.rs   // RFB main loop
├── openvnc-transport/
│   ├── src/
│   │   ├── tcp.rs     // TCP + TLS listener (rustls)
│   │   ├── quic.rs    // QUIC listener (quinn)
│   │   └── connection.rs // unifies streams
├── openvnc-screen/
│   ├── src/
│   │   ├── windows.rs  // ScreenCapture impl. via Desktop Duplication
│   │   ├── x11.rs      // impl. via XGetImage/XDamage
│   │   ├── wayland.rs  // impl. via PipeWire
│   │   ├── mac.rs      // impl. via CGDisplayStream
│   │   └── lib.rs      // trait + selects impl
├── openvnc-input/
│   ├── src/
│   │   ├── windows.rs  // SendInput
│   │   ├── x11.rs      // XTest
│   │   └── lib.rs      // trait + selects impl
└── examples/
    ├── client_rust/    // demo of using the RFB protocol
    └── server_native/  // future: example using the OpenVNC protocol
```

Example internal API/structs (Rust pseudocode):

```rust
struct PixelFormat {
    bits_per_pixel: u8,
    depth: u8,
    big_endian: bool,
    true_color: bool,
    red_max: u16,
    green_max: u16,
    blue_max: u16,
    red_shift: u8,
    green_shift: u8,
    blue_shift: u8,
}

struct DisplayInfo {
    width: u32,
    height: u32,
    scale: f32, // DPI scaling
    offset_x: i32,
    offset_y: i32,
}

pub trait ScreenCapture {
    fn new(config: CaptureConfig) -> Result<Self> where Self: Sized;
    fn capture_frame(&mut self) -> Result<ScreenFrame>;
    fn displays(&self) -> Vec<DisplayInfo>;
}

pub struct ScreenFrame {
    pub pixels: Vec<u8>, // BGRA
    pub width: u32,
    pub height: u32,
}

pub trait InputInjector {
    fn inject_key(&self, key_sym: u32, down: bool) -> Result<()>;
    fn inject_pointer(&self, x: u16, y: u16, button_mask: u8) -> Result<()>;
}

// Example RFB server loop (simplified):
fn handle_rfb_client(mut conn: RfbConnection, injector: Arc<dyn InputInjector>, screen: Arc<Mutex<ScreenFrame>>) {
    conn.handshake().unwrap();
    let pf = conn.server_init().unwrap();
    loop {
        match conn.read_client_message().unwrap() {
            ClientMessage::FramebufferUpdateRequest { incremental, x, y, w, h } => {
                let frame = screen.lock().unwrap();
                let rects = compute_rects(&frame, incremental, x, y, w, h);
                conn.send_framebuffer_update(&frame, &pf, &rects).unwrap();
            }
            ClientMessage::PointerEvent { x, y, button_mask } => {
                injector.inject_pointer(x, y, button_mask).ok();
            }
            ClientMessage::KeyEvent { key, down } => {
                injector.inject_key(key, down).ok();
            }
            ClientMessage::ClientCutText { text } => {
                // Optional: apply the text to the server clipboard
            }
        }
    }
}
```

The configuration options (`config.toml`) must have secure defaults, for example:

```toml
listen_addr = "0.0.0.0:5900"
shared = true
tls = false
allowed_users = ["user1", "user2"]  # optional
```

With this modular, detailed architecture, the **OpenVNC server in Rust** will be able to serve current RFB clients (RFC 6143 compatibility) and, in the future, OpenVNC protocol clients, all while benefiting from the safety and performance Rust offers.

**Sources:** RFB protocol specification (RFC 6143); documentation for the _scrap/scrcap_ crates for cross-platform screen capture; the _rdev_ crate for event injection (X11/Windows/Mac); _quinn_ for QUIC; _rustls_ for TLS.
