from http.server import BaseHTTPRequestHandler, HTTPServer


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/login':
            self.send_response(200)
            self.send_header('Set-Cookie', 'sid=TESTVALUE123; Path=/; HttpOnly; SameSite=Lax')
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(b'logged in (cookie set)')
        elif self.path == '/whoami':
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(('server got: ' + self.headers.get('Cookie', '(none)')).encode())
        else:
            self.send_response(404)
            self.end_headers()


if __name__ == '__main__':
    print('Listening on http://localhost:8000 ...')
    HTTPServer(('localhost', 8000), H).serve_forever()
