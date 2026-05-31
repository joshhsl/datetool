FROM node:20-alpine

WORKDIR /app

COPY package*.json ./
RUN npm ci --omit=dev

COPY server.js ./
COPY date-app.html ./

RUN mkdir -p /app/data

EXPOSE 3000

CMD ["node", "server.js"]
