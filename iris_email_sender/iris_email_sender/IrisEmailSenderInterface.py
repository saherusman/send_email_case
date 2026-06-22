import re
import smtplib
import requests
import urllib3
urllib3.disable_warnings()
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from iris_interface.IrisModuleInterface import IrisModuleInterface
import iris_interface.IrisInterfaceStatus as InterfaceStatus

class IrisEmailSenderInterface(IrisModuleInterface):
    name = "iris_email_sender"
    _module_name = "iris_email_sender"
    _module_description = "Send case details via email"
    _interface_version = 1.2
    _module_version = "1.0.0"
    _module_type = "module_processor"
    _pipeline_support = False

    _module_configuration = [
        {
            "param_name": "smtp_host",
            "param_human_name": "SMTP Host",
            "param_description": "SMTP server hostname",
            "default": "smtp.gmail.com",
            "mandatory": True,
            "type": "string"
        },
        {
            "param_name": "smtp_port",
            "param_human_name": "SMTP Port",
            "param_description": "SMTP server port",
            "default": 587,
            "mandatory": True,
            "type": "int"
        },
        {
            "param_name": "smtp_user",
            "param_human_name": "SMTP Email",
            "param_description": "Sender email address",
            "default": "",
            "mandatory": True,
            "type": "string"
        },
        {
            "param_name": "smtp_password",
            "param_human_name": "SMTP Password",
            "param_description": "Your email app password",
            "default": "",
            "mandatory": True,
            "type": "sensitive_string"
        },
        {
            "param_name": "iris_api_key",
            "param_human_name": "IRIS API Key",
            "param_description": "IRIS API key to fetch case details",
            "default": "",
            "mandatory": True,
            "type": "sensitive_string"
        },
        {
            "param_name": "iris_base_url",
            "param_human_name": "IRIS Base URL",
            "param_description": "Base URL of this IRIS instance, used internally to fetch case details via API (e.g. https://192.168.18.183)",
            "default": "",
            "mandatory": True,
            "type": "string"
        },
        {
            "param_name": "mdir_ir_url",
            "param_human_name": "MDIR-IR Portal URL",
            "param_description": "URL for the MDIR-IR button in the email",
            "default": "",
            "mandatory": True,
            "type": "string"
        }
    ]

    def is_ready(self):
        return True

    def register_hooks(self, module_id):
        self.register_to_hook(module_id, iris_hook_name="on_manual_trigger_case",
                              manual_hook_name="Send Case Email")

    def _get_config(self):
        """Fetch module configuration as a plain dict using the real iris-interface API."""
        if not hasattr(self, '_config_cache'):
            status = self.get_configuration_dict()
            if status.is_success():
                self._config_cache = status.get_data()
            else:
                self.log.error(f"Failed to load configuration: {status.message}")
                self._config_cache = {}
        return self._config_cache

    def _get_param(self, name, default=""):
        return self._get_config().get(name, default)

    def hooks_handler(self, hook_name, hook_ui_name, data):
        self.log.info(f"hook={hook_name}, ui={hook_ui_name}, data={data}")
        if hook_name == "on_manual_trigger_case":
            return self._handle_send_case_email(data, hook_ui_name)
        return InterfaceStatus.I2Error(data=data, logs=["Unknown hook"])

    # ------------------------------------------------------------------ #
    #  Internal helpers                                                    #
    # ------------------------------------------------------------------ #

    def _handle_send_case_email(self, data, hook_ui_name):
        # Extract case_id from data object
        case_id = None
        if isinstance(data, list) and len(data) > 0:
            item = data[0]
            if hasattr(item, 'case_id'):
                case_id = item.case_id

        # Extract recipient email from hook_ui_name ("Send Case Email|email@x.com")
        to_email = None
        if hook_ui_name and '|' in hook_ui_name:
            to_email = hook_ui_name.split('|', 1)[1].strip()

        self.log.info(f"Case ID: {case_id}, To: {to_email}")

        if not to_email:
            return InterfaceStatus.I2Error(data=data, logs=["No recipient email provided"])
        if not case_id:
            return InterfaceStatus.I2Error(data=data, logs=["Could not determine case ID"])

        try:
            self._send_email(to_email, case_id)
            return InterfaceStatus.I2Success(data=data, logs=[f"Email sent to {to_email}"])
        except Exception as e:
            self.log.error(f"Email failed: {str(e)}")
            return InterfaceStatus.I2Error(data=data, logs=[f"Failed to send email: {str(e)}"])

    def _get_case(self, case_id):
        api_key  = self._get_param("iris_api_key", "")
        soar_url = self._get_param("iris_base_url", "")
        r = requests.get(
            f"{soar_url}/manage/cases/{case_id}",
            headers={"Authorization": f"Bearer {api_key}"},
            verify=False
        )
        if r.status_code == 200:
            return r.json().get("data", {})
        return {}

    def _extract_field(self, text, field):
        pattern = rf'{field}[:\s]+([^\n<]+)'
        m = re.search(pattern, text, re.IGNORECASE)
        return m.group(1).strip() if m else None

    def _parse_alert_details(self, raw):
        text = re.sub(r'<br\s*/?>', '\n', raw or '')
        text = re.sub(r'<[^>]+>', '', text)
        text = re.sub(r'\*\*', '', text)
        text = re.sub(r'•', '', text)
        text = re.sub(r'&[a-z]+;', ' ', text)

        rule        = self._extract_field(text, 'Rule')
        description = self._extract_field(text, 'Description')
        wazuh_sev   = self._extract_field(text, 'Wazuh Severity')
        alert_type  = self._extract_field(text, 'Alert Type')
        agent       = self._extract_field(text, 'Agent(?! ID)(?! IP)')
        agent_ip    = self._extract_field(text, 'Agent IP')
        timestamp   = self._extract_field(text, 'Timestamp')

        if timestamp:
            timestamp = timestamp.split('.')[0].replace('T', ' ').strip()

        lines = []
        if agent and agent_ip:
            lines.append(f'A security alert was triggered from <strong>Wazuh</strong> on agent <strong>{agent}</strong> ({agent_ip}).')
        if rule:
            lines.append(f'Rule <strong>{rule}</strong> was detected during log analysis.')
        if description and description.lower() not in ['n/a', 'none', '']:
            lines.append(f'Description: <strong>{description}</strong>.')
        if wazuh_sev and alert_type:
            lines.append(f'Wazuh severity level <strong>{wazuh_sev}</strong> — Alert type: <strong>{alert_type}</strong>.')
        elif wazuh_sev:
            lines.append(f'Wazuh severity level: <strong>{wazuh_sev}</strong>.')
        if timestamp:
            lines.append(f'Event recorded on <strong>{timestamp} UTC</strong>.')
        if not lines:
            clean_lines = [l.strip() for l in text.splitlines()
                           if l.strip() and not l.strip().startswith('#') and len(l.strip()) > 5]
            lines = clean_lines[:4]

        return '<br>'.join(lines)

    def _make_tags_html(self, tags_str):
        if not tags_str:
            return '<span style="color:#999999;">N/A</span>'
        tags = [t.strip() for t in tags_str.split(',') if t.strip()]
        html = ''
        for tag in tags:
            html += f'<span style="background:#fff0f0;color:#cc3300;padding:2px 8px;border-radius:8px;font-size:11px;margin-right:4px;">{tag}</span>'
        return html

    def _send_email(self, to_email, case_id):
        smtp_host = self._get_param("smtp_host", "smtp.gmail.com")
        smtp_port = self._get_param("smtp_port", 587)
        smtp_user = self._get_param("smtp_user", "")
        smtp_pass = self._get_param("smtp_password", "")
        soar_ext  = self._get_param("iris_base_url", "")
        mdir_url  = self._get_param("mdir_ir_url", "")

        case      = self._get_case(case_id)
        case_url  = f"{soar_ext}/case?cid={case_id}"

        raw_name  = case.get('case_name', 'N/A')
        case_name = re.sub(r'^#\d+\s*-\s*', '', raw_name).strip()

        state       = case.get('state_name', 'N/A')
        customer    = case.get('customer_name', 'N/A')
        open_date   = case.get('open_date', 'N/A')
        tags_html   = self._make_tags_html(case.get('case_tags', ''))
        alert_html  = self._parse_alert_details(case.get('case_description', ''))

        state_color = '#1a7a4a' if state == 'Open' else '#cc3300'
        state_bg    = '#e8f8f0' if state == 'Open' else '#fff0f0'

        subject = f"[SOAR] Case #{case_id} - Security Notification"

        html = f"""<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"></head>
<body style="margin:0;padding:20px;background:#f0f2f5;font-family:Arial,sans-serif;">
<div style="max-width:580px;margin:0 auto;background:#ffffff;border-radius:8px;overflow:hidden;box-shadow:0 2px 12px rgba(0,0,0,0.08);">
  <div style="background:linear-gradient(135deg,#1a2a4a 0%,#243860 100%);padding:32px 30px;text-align:center;">
    <div style="font-size:11px;letter-spacing:3px;color:#8aa4cc;text-transform:uppercase;margin-bottom:8px;">CydeaTech SOAR</div>
    <div style="font-size:20px;font-weight:bold;color:#ffffff;">Security Case Notification</div>
    <div style="margin-top:12px;">
      <span style="background:rgba(231,76,60,0.2);border:1px solid #e74c3c;color:#ff8070;padding:4px 14px;border-radius:20px;font-size:11px;letter-spacing:1px;">⚠ ACTIVE CASE</span>
    </div>
  </div>
  <div style="padding:28px 30px;">
    <div style="font-size:10px;font-weight:bold;color:#1a2a4a;letter-spacing:2px;text-transform:uppercase;margin-bottom:14px;">Case Summary</div>
    <table style="width:100%;border-collapse:collapse;font-size:13px;margin-bottom:24px;">
      <tr style="border-bottom:1px solid #f0f0f0;">
        <td style="padding:8px 0;color:#999999;width:38%;">Case ID</td>
        <td style="padding:8px 0;color:#1a1a1a;font-weight:bold;">#{case.get('case_id', case_id)}</td>
      </tr>
      <tr style="border-bottom:1px solid #f0f0f0;">
        <td style="padding:8px 0;color:#999999;">Case Name</td>
        <td style="padding:8px 0;color:#1a1a1a;">{case_name}</td>
      </tr>
      <tr style="border-bottom:1px solid #f0f0f0;">
        <td style="padding:8px 0;color:#999999;">Customer</td>
        <td style="padding:8px 0;color:#1a1a1a;">{customer}</td>
      </tr>
      <tr style="border-bottom:1px solid #f0f0f0;">
        <td style="padding:8px 0;color:#999999;">Status</td>
        <td style="padding:8px 0;">
          <span style="background:{state_bg};color:{state_color};padding:2px 10px;border-radius:10px;font-size:11px;font-weight:bold;">{state}</span>
        </td>
      </tr>
      <tr style="border-bottom:1px solid #f0f0f0;">
        <td style="padding:8px 0;color:#999999;">Tags</td>
        <td style="padding:8px 0;">{tags_html}</td>
      </tr>
      <tr>
        <td style="padding:8px 0;color:#999999;">Open Date</td>
        <td style="padding:8px 0;color:#1a1a1a;">{open_date}</td>
      </tr>
    </table>
    <div style="font-size:10px;font-weight:bold;color:#1a2a4a;letter-spacing:2px;text-transform:uppercase;margin-bottom:12px;">Alert Details</div>
    <div style="background:#f8f9fb;border-radius:6px;padding:16px 18px;border-left:3px solid #1a2a4a;margin-bottom:24px;font-size:13px;color:#333333;line-height:2;">
      {alert_html}
    </div>
    <div style="text-align:left;">
      <div style="font-size:12px;font-weight:bold;color:#1a2a4a;text-transform:uppercase;margin-bottom:8px;">SOC PORTAL</div>
      <a href="{mdir_url}" style="display:inline-block;background:#1a2a4a;color:#ffffff;padding:13px 40px;border-radius:6px;text-decoration:none;font-size:14px;font-weight:bold;">MDIR-IR</a>
    </div>
  </div>
  <div style="background:#f8f9fb;border-top:1px solid #eeeeee;padding:14px;text-align:center;font-size:11px;color:#aaaaaa;">
    Automated notification from <strong style="color:#1a2a4a;">CydeaTech SOAR</strong> &nbsp;·&nbsp; Do not reply
  </div>
</div>
</body>
</html>"""

        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"]    = smtp_user
        msg["To"]      = to_email
        msg.attach(MIMEText(html, "html"))

        with smtplib.SMTP(smtp_host, smtp_port) as s:
            s.starttls()
            s.login(smtp_user, smtp_pass)
            s.sendmail(smtp_user, to_email, msg.as_string())

        self.log.info(f"Email sent to {to_email} for case {case_id}")
