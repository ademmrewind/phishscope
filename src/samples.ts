// Example messages for the "Try a sample" buttons and the tests.
// Every malicious domain uses the reserved .example TLD (RFC 2606) and every
// IP comes from documentation ranges, so nothing here is live or clickable.

const b64 = (s: string) => btoa(String.fromCharCode(...new TextEncoder().encode(s))).replace(/(.{76})/g, "$1\n");

export const PHISHING = `Return-Path: <bounce-7731@bulk-sender.example>
Received: from mx.recipient.example (mx.recipient.example [198.51.100.10])
	by inbox.recipient.example with ESMTPS id 8F2A1; Mon, 7 Dec 2026 03:14:22 +0000
Received: from mail.bulk-sender.example (unknown [203.0.113.50])
	by mx.recipient.example with ESMTP id 41C9; Mon, 7 Dec 2026 03:14:19 +0000
Authentication-Results: mx.recipient.example;
	spf=softfail (domain of bulk-sender.example does not designate 203.0.113.50) smtp.mailfrom=bulk-sender.example;
	dkim=none;
	dmarc=fail (p=NONE) header.from=rnicrosoft-support.example
From: "Microsoft 365 Security <no-reply@microsoft.com>" <alert@rnicrosoft-support.example>
Reply-To: helpdesk-verify@mailbox-secure.example
To: you@recipient.example
Subject: =?utf-8?B?QWN0aW9uIHJlcXVpcmVkOiB5b3VyIHBhc3N3b3JkIGV4cGlyZXMgaW4gMjQgaG91cnMg4pqg?=
Date: Mon, 7 Dec 2026 03:14:10 +0000
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="==outer=="

--==outer==
Content-Type: multipart/alternative; boundary="==alt=="

--==alt==
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: quoted-printable

Unusual sign-in activity was detected on your account.
Your password expires within 24 hours. Verify your account immediately to a=
void suspension: http://rnicrosoft-support.example/login?session=3D8812

--==alt==
Content-Type: text/html; charset=utf-8
Content-Transfer-Encoding: quoted-printable

<html><body style=3D"font-family:Segoe UI">
<p><b>Unusual sign-in activity</b> was detected on your account.</p>
<p>Your password expires <b>within 24 hours</b>. Verify your account immedia=
tely to avoid suspension.</p>
<p><a href=3D"http://rnicrosoft-support.example/login?session=3D8812">https:=
//account.microsoft.com/security</a></p>
<p><a href=3D"http://203.0.113.50/keep-password">Keep my current password</a></=
p>
</body></html>

--==alt==--

--==outer==
Content-Type: text/html; name="Password_Reset_Form.pdf.html"
Content-Disposition: attachment; filename="Password_Reset_Form.pdf.html"
Content-Transfer-Encoding: base64

${b64("<html><body>Sample attachment for PhishScope. It does nothing.</body></html>")}
--==outer==--
`;

export const PHISHING_TR = `Return-Path: <noreply@kargo-bildirim.example>
Received: from smtp.kargo-bildirim.example (smtp.kargo-bildirim.example [192.0.2.77])
	by mx.alici.example with ESMTP id 77AB; Tue, 8 Dec 2026 10:02:11 +0300
Received-SPF: fail (alici.example: domain of kargo-bildirim.example does not designate 192.0.2.77 as permitted sender)
From: "Yurtici Kargo" <bilgi@yurtici-kargo-teslimat.example>
To: siz@alici.example
Subject: =?utf-8?Q?Kargonuz_teslim_edilemedi_=E2=80=93_adres_do=C4=9Frulama_gerekli?=
Date: Tue, 8 Dec 2026 10:02:05 +0300
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8
Content-Transfer-Encoding: 8bit

<p>Sayın müşterimiz,</p>
<p>Gönderiniz adres eksikliği nedeniyle teslim edilemedi. <b>24 saat içinde</b> adresinizi doğrulamazsanız kargonuz iade edilecektir.</p>
<p>Gümrük ücreti olan 14,90 TL'yi kart numaranız ile hemen ödeyin:</p>
<form action="https://odeme.yurtici-kargo-teslimat.example/pay"><input name="kart"><input name="cvv"><button>Öde</button></form>
<p><a href="https://tinyurl.com/example-teslimat">Gönderimi takip et</a></p>
`;

export const LEGIT = `Return-Path: <bounces+12345@em.github.com>
Received: from o1.em.github.com (o1.em.github.com [192.0.2.21])
	by mx.recipient.example with ESMTPS id 5B6C; Wed, 9 Dec 2026 15:20:03 +0000
Authentication-Results: mx.recipient.example;
	spf=pass smtp.mailfrom=em.github.com;
	dkim=pass header.d=github.com header.s=pf2023;
	dmarc=pass (p=REJECT) header.from=github.com
From: GitHub <noreply@github.com>
To: you@recipient.example
Subject: [GitHub] A new SSH key was added to your account
Date: Wed, 9 Dec 2026 15:20:01 +0000
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Hey there!

A new public key was added to your account. If you added this key, you can
ignore this message. If you did not, review the keys on your account:

https://github.com/settings/keys

Thanks,
The GitHub Team
`;
