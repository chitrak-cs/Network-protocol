// ============================================================================
// demos_mail.cpp - the smtp and pop3 demos (thin wrappers around mail.cpp)
// ============================================================================

#include "netproto/app/mail.hpp"

#include "netproto/core/console.hpp"

namespace netproto::app {

namespace {
MailMessage sample_mail(const std::string& to, bool attach) {
    MailMessage m;
    m.from = "bob@example.test";
    m.to = {to};
    m.subject = attach ? "Lab report with attachment" : "Lunch?";
    m.text = attach ? "Hi Alice,\nthe report is attached.\n.\n(That lone dot above is dot-stuffed on the wire.)\n"
                    : "Hi Alice, are we still on for lunch?\n";
    if (attach) {
        m.attachment_name = "report.bin";
        for (int i = 0; i < 90; ++i) m.attachment.push_back(uint8_t(i * 3));
    }
    return m;
}
} // namespace

int run_smtp_demo(const Args& args) {
    heading("SMTP (RFC 5321) + MIME (RFC 2045/2046)");
    Mailbox box;
    SmtpServer srv(box);
    if (!srv.start(uint16_t(args.get_int("port", 0)))) { sayln("cannot bind port"); return 1; }
    log_note("server on 127.0.0.1:" + std::to_string(srv.port()) + " (the server prints both sides of the dialogue)");
    sayln();
    if (!smtp_send(srv.port(), sample_mail("alice@example.test", true))) { sayln("SMTP delivery failed"); return 1; }
    srv.stop();
    sayln();
    auto mails = box.messages("alice");
    kv("mailbox of alice", std::to_string(mails.size()) + " message(s), " + std::to_string(mails.empty() ? 0 : mails[0].raw.size()) + " bytes");
    std::string name;
    Bytes data;
    if (!mails.empty() && extract_attachment(mails[0].raw, name, data))
        kv("attachment decoded", name + ", " + std::to_string(data.size()) + " bytes (base64 round trip ok)");
    else { sayln("attachment not found"); return 1; }
    return 0;
}

int run_pop3_demo(const Args& args) {
    heading("POP3 (RFC 1939) fed by SMTP");
    Mailbox box;
    SmtpServer smtp(box);
    Pop3Server pop(box);
    if (!smtp.start(0) || !pop.start(uint16_t(args.get_int("port", 0)))) { sayln("cannot bind port"); return 1; }
    log_note("step 1: SMTP delivery of two messages to alice@example.test (SMTP server on port " + std::to_string(smtp.port()) + ")");
    set_quiet(true);                       // the SMTP dialogue is shown by `netproto smtp`
    bool ok = smtp_send(smtp.port(), sample_mail("alice@example.test", false)) &&
              smtp_send(smtp.port(), sample_mail("alice@example.test", true));
    smtp.stop();
    set_quiet(false);
    kv("alice's mailbox", std::to_string(box.messages("alice").size()) + " messages stored by the SMTP server");
    if (!ok) { sayln("SMTP delivery failed"); return 1; }
    sayln();
    log_note("step 2: POP3 session (the server prints both sides); the password is 'secret'");
    sayln();
    Pop3Result r = pop3_fetch(pop.port(), "alice", "secret", true, true);
    sayln();
    log_note("step 3: second session after DELE + QUIT");
    Pop3Result r2 = pop3_fetch(pop.port(), "alice", "secret", false, false);
    pop.stop();
    if (!r.ok || !r2.ok) { sayln("POP3 failed"); return 1; }
    kv("first session", std::to_string(r.count) + " messages retrieved and deleted");
    kv("second session", std::to_string(r2.count) + " messages left");

    heading("IMAP4rev1 (RFC 3501) walkthrough, text only");
    const char* imap[] = {
        "S: * OK IMAP4rev1 server ready",
        "C: a1 LOGIN alice secret                 (a1 is the client-chosen tag; every reply to it carries a1)",
        "S: a1 OK LOGIN completed",
        "C: a2 SELECT INBOX                       (mailbox stays on the server, unlike POP3 download-and-delete)",
        "S: * 2 EXISTS",
        "S: * 0 RECENT",
        "S: * FLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft)",
        "S: a2 OK [READ-WRITE] SELECT completed",
        "C: a3 FETCH 1 (FLAGS BODY[HEADER.FIELDS (FROM SUBJECT)])   (fetch only the parts you need)",
        "S: * 1 FETCH (FLAGS () BODY[HEADER.FIELDS (FROM SUBJECT)] {58} ...)",
        "S: a3 OK FETCH completed",
        "C: a4 STORE 1 +FLAGS (\\Seen)               (state such as read/unread is kept on the server)",
        "S: * 1 FETCH (FLAGS (\\Seen))",
        "S: a4 OK STORE completed",
        "C: a5 SEARCH UNSEEN",
        "S: * SEARCH 2",
        "S: a5 OK SEARCH completed",
        "C: a6 LOGOUT",
        "S: * BYE IMAP4rev1 server logging out",
        "S: a6 OK LOGOUT completed",
    };
    for (const char* l : imap) {
        std::string s = l;
        sayln((s[0] == 'C' ? color::BOLD_GREEN : color::BOLD_YELLOW) + s.substr(0, 2) + color::RESET + s.substr(2));
    }
    return 0;
}

} // namespace netproto::app
