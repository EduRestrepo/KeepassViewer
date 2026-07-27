import json
import subprocess
from http.server import HTTPServer, BaseHTTPRequestHandler

class AuthHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/auth':
            content_length = int(self.headers.get('Content-Length', 0))
            post_data = self.rfile.read(content_length)
            try:
                post_str = post_data.decode('utf-8', errors='replace')
                try:
                    data = json.loads(post_str)
                except Exception:
                    import re
                    cleaned_json = re.sub(r'(?<!\\)\\(?!["\\/bfnrtu])', r'\\\\', post_str)
                    data = json.loads(cleaned_json)

                username = data.get('username', '')
                password = data.get('password', '')


                clean_user = username.split('\\')[-1].split('@')[0].strip()
                if "@" in username or "\\" in username:
                    bind_user = username
                else:
                    bind_user = f"{clean_user}@PEREZ-LLORCA.NET"

                escaped_bind = bind_user.replace("'", "''")
                escaped_pass = password.replace("'", "''")
                escaped_clean = clean_user.replace("'", "''")
                
                # PowerShell script block to validate via native .NET AD API
                ps_code = f"""
                [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
                Add-Type -AssemblyName System.DirectoryServices.AccountManagement
                try {{
                    $pc = [System.DirectoryServices.AccountManagement.PrincipalContext]::new(
                        [System.DirectoryServices.AccountManagement.ContextType]::Domain,
                        'PEREZ-LLORCA.NET',
                        '{escaped_bind}',
                        '{escaped_pass}'
                    )
                    $valid = $pc.ValidateCredentials('{escaped_clean}', '{escaped_pass}')
                    if (-not $valid) {{
                        $valid = $pc.ValidateCredentials('{escaped_bind}', '{escaped_pass}')
                    }}
                    if ($valid) {{
                        $groups = @()
                        $u = [System.DirectoryServices.AccountManagement.UserPrincipal]::FindByIdentity($pc, '{escaped_clean}')
                        if ($u) {{
                            foreach ($g in $u.GetAuthorizationGroups()) {{
                                if ($g.Name) {{ $groups += $g.Name }}
                                if ($g.DistinguishedName) {{ $groups += $g.DistinguishedName }}
                            }}
                        }}
                        $out = @{{ valid = $true; groups = $groups }}
                    }} else {{
                        $out = @{{ valid = $false; groups = @() }}
                    }}
                }} catch {{
                    $out = @{{ valid = $false; error = $_.Exception.Message; groups = @() }}
                }}
                $out | ConvertTo-Json
                """

                proc = subprocess.run(
                    ["powershell", "-NoProfile", "-Command", ps_code],
                    capture_output=True
                )

                stdout_text = proc.stdout.decode('utf-8', errors='replace').strip()
                start_idx = stdout_text.find('{')
                end_idx = stdout_text.rfind('}')
                if start_idx != -1 and end_idx != -1 and end_idx >= start_idx:
                    json_str = stdout_text[start_idx:end_idx + 1]
                    result = json.loads(json_str)
                else:
                    result = {"valid": False, "error": f"Non-JSON output: {stdout_text}"}

                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps(result).encode('utf-8'))


                
            except Exception as e:
                self.send_response(500)
                self.end_headers()
                self.wfile.write(json.dumps({"valid": False, "error": str(e)}).encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()

def run(server_class=HTTPServer, handler_class=AuthHandler, port=8888):
    server_address = ('', port)
    httpd = server_class(server_address, handler_class)
    print(f"Starting Auth Bridge on port {port}...")
    httpd.serve_forever()

if __name__ == '__main__':
    run()
