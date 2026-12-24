FROM node:24-alpine

WORKDIR /app

COPY web/package.json ./
RUN npm install --no-audit --no-fund

COPY web ./
ARG API_INTERNAL_URL=http://api:3001
ENV API_INTERNAL_URL=${API_INTERNAL_URL}

RUN npm run build

ENV PORT=3000
EXPOSE 3000

CMD ["npm", "run", "start"]
