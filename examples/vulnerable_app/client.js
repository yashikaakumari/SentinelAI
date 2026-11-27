// Deliberately insecure code for trying out SentinelAI. Never deploy it.
function greet(box, name) {
  box.innerHTML = "<h1>Hello " + name + "</h1>";
}

function findUser(db, id) {
  return db.query("SELECT * FROM users WHERE id = " + id);
}
