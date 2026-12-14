import threading

from flask import Flask, abort, jsonify, request

app = Flask(__name__)

_lock = threading.Lock()
_notes = {}
_next_id = 1


@app.get("/")
def root():
    return jsonify({"status": "ok"}), 200


@app.get("/echo")
def echo():
    msg = request.args.get("msg", "")
    return jsonify({"msg": msg}), 200


@app.post("/notes")
def create_note():
    global _next_id

    if request.mimetype != "application/json":
        abort(415)

    data = request.get_json(silent=True)

    if not isinstance(data, dict) or not isinstance(data.get("text"), str):
        abort(400)

    with _lock:
        note_id = _next_id
        _next_id += 1
        _notes[note_id] = data["text"]

    return jsonify({"id": note_id}), 201


@app.get("/notes/<int:note_id>")
def get_note(note_id):
    with _lock:
        text = _notes.get(note_id)
    if text is None:
        abort(404)
    return jsonify({"id": note_id, "text": text}), 200


@app.delete("/notes/<int:note_id>")
def delete_note(note_id):
    with _lock:
        existed = _notes.pop(note_id, None)
    if existed is None:
        abort(404)
    return "", 204


@app.errorhandler(400)
@app.errorhandler(404)
@app.errorhandler(405)
@app.errorhandler(415)
def json_error(err):
    return jsonify({"error": err.name}), err.code


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, threaded=True)
