FROM node:22-alpine
WORKDIR /app
COPY package.json scenarios.json ./
COPY bin bin
COPY src src
RUN mkdir /work && chown node /work
USER node
WORKDIR /work
ENTRYPOINT ["node", "/app/bin/mail-crashtest.js"]
CMD ["--help"]
