const bcrypt = require('bcryptjs');

const password = process.argv[2];
if (!password) {
  console.log('Gebruik: node hash-password.js jouw_wachtwoord');
  process.exit(1);
}

bcrypt.hash(password, 12).then(hash => {
  console.log('\nGebruik deze waarde als ADMIN_PASSWORD in je .env of docker-compose.yml:\n');
  console.log(hash);
  console.log('');
});
