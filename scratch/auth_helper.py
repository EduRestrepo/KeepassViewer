import json
import os
import subprocess
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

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

                username = (data.get('username') or '').strip()
                password = data.get('password') or ''

                clean_user = username.split('\\')[-1].split('@')[0].strip()
                if "@" in username or "\\" in username:
                    bind_user = username
                else:
                    bind_user = f"{clean_user}@PEREZ-LLORCA.NET"

                ps_code = r"""
                [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
                Add-Type -AssemblyName System.DirectoryServices.AccountManagement
                $rawUser = $env:KPV_AUTH_USER
                $pass = $env:KPV_AUTH_PASS
                $cleanUser = $env:KPV_AUTH_CLEAN
                $bindUser = $env:KPV_AUTH_BIND
                $lastErr = $null
                try {
                    $valid = $false
                    $pc = $null
                    $u = $null
                    try {
                        $pc = [System.DirectoryServices.AccountManagement.PrincipalContext]::new(
                            [System.DirectoryServices.AccountManagement.ContextType]::Domain,
                            'PEREZ-LLORCA.NET'
                        )
                        $u = [System.DirectoryServices.AccountManagement.UserPrincipal]::FindByIdentity($pc, $rawUser)
                        if (-not $u -and $cleanUser -ne $rawUser) {
                            $u = [System.DirectoryServices.AccountManagement.UserPrincipal]::FindByIdentity($pc, $cleanUser)
                        }
                        if ($u -and $u.SamAccountName) {
                            $valid = $pc.ValidateCredentials($u.SamAccountName, $pass)
                        }
                        if (-not $valid) {
                            $valid = $pc.ValidateCredentials($cleanUser, $pass)
                        }
                        if (-not $valid) {
                            $valid = $pc.ValidateCredentials($bindUser, $pass)
                        }
                    } catch {
                        $lastErr = $_.Exception.Message
                        $pc = $null
                    }

                    if (-not $valid) {
                        try {
                            $pc = [System.DirectoryServices.AccountManagement.PrincipalContext]::new(
                                [System.DirectoryServices.AccountManagement.ContextType]::Domain,
                                'PEREZ-LLORCA.NET',
                                $bindUser,
                                $pass
                            )
                            $u = $null
                            try { $u = [System.DirectoryServices.AccountManagement.UserPrincipal]::FindByIdentity($pc, $rawUser) } catch {}
                            if (-not $u -and $cleanUser -ne $rawUser) {
                                try { $u = [System.DirectoryServices.AccountManagement.UserPrincipal]::FindByIdentity($pc, $cleanUser) } catch {}
                            }
                            if ($u -and $u.SamAccountName) {
                                $valid = $pc.ValidateCredentials($u.SamAccountName, $pass)
                            }
                            if (-not $valid) {
                                $valid = $pc.ValidateCredentials($cleanUser, $pass)
                            }
                            if (-not $valid) {
                                $valid = $pc.ValidateCredentials($bindUser, $pass)
                            }
                            if ($valid) { $lastErr = $null }
                        } catch {
                            $lastErr = $_.Exception.Message
                        }
                    }

                    if ($valid) {
                        $groups = @()
                        $resolvedName = $cleanUser
                        try {
                            if (-not $u) {
                                $u = [System.DirectoryServices.AccountManagement.UserPrincipal]::FindByIdentity($pc, $rawUser)
                            }
                            if (-not $u -and $cleanUser -ne $rawUser) {
                                $u = [System.DirectoryServices.AccountManagement.UserPrincipal]::FindByIdentity($pc, $cleanUser)
                            }
                            if ($u) {
                                if ($u.SamAccountName) { $resolvedName = $u.SamAccountName }
                                foreach ($g in $u.GetAuthorizationGroups()) {
                                    if ($g.Name) { $groups += $g.Name }
                                    if ($g.DistinguishedName) { $groups += $g.DistinguishedName }
                                }
                            }
                        } catch {}
                        $out = @{ valid = $true; username = $resolvedName; groups = $groups }
                    } else {
                        $out = @{ valid = $false; error = $lastErr; groups = @() }
                    }
                } catch {
                    $out = @{ valid = $false; error = $_.Exception.Message; groups = @() }
                }
                $out | ConvertTo-Json -Compress
                """

                env = os.environ.copy()
                env['KPV_AUTH_USER'] = username
                env['KPV_AUTH_PASS'] = password
                env['KPV_AUTH_CLEAN'] = clean_user
                env['KPV_AUTH_BIND'] = bind_user

                proc = subprocess.run(
                    ["powershell", "-NoProfile", "-Command", ps_code],
                    env=env,
                    capture_output=True,
                    timeout=20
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

def run(server_class=ThreadingHTTPServer, handler_class=AuthHandler, port=8888):
    server_address = ('', port)
    httpd = server_class(server_address, handler_class)
    print(f"Starting Auth Bridge on port {port}...")
    httpd.serve_forever()

if __name__ == '__main__':
    run()
